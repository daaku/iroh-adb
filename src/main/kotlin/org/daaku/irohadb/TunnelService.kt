package org.daaku.irohadb

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import android.util.Log
import androidx.core.app.ServiceCompat
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Runs the tunnel: lib/<abi>/libiroh_adb.so from the APK, which Android
 * extracts to the one place an app may run programs from. It reads commands
 * on stdin and prints its state as a line of JSON on stdout each time it
 * changes; see device() in main.rs. A foreground service, so Android lets it
 * run while other apps are open, but it holds no wake lock: when the device
 * sleeps, so does the tunnel. Once stopped, it only comes back by itself on
 * a TV or a device that's plugged in; see unattended().
 */
class TunnelService : Service() {
    interface Listener {
        fun onState(state: JSONObject?)
    }

    companion object {
        const val TAG = "iroh-adb"
        private const val CHANNEL = "tunnel"
        /** How long a pairing code outlives the app being on screen. */
        private val CODE_LIFE = TimeUnit.MINUTES.toMillis(10)

        var listener: Listener? = null
        var state: JSONObject? = null
        private var running: TunnelService? = null

        /** Sends a command to the tunnel, starting it if need be. */
        fun send(c: Context, cmd: String) {
            val service = running
            if (service != null) {
                service.write(cmd)
            } else {
                c.startForegroundService(Intent(c, TunnelService::class.java).putExtra("cmd", cmd))
            }
        }

        /** The app was left: drops the pairing code if it isn't back in a while. */
        fun expireCode() {
            val service = running ?: return
            service.ui.removeCallbacks(service.expire)
            service.ui.postDelayed(service.expire, CODE_LIFE)
        }

        /** The app is back, so the code is good for as long as it's open. */
        fun keepCode() {
            running?.let { it.ui.removeCallbacks(it.expire) }
        }

        /** Whether any computer is paired: written by the tunnel, a line each. */
        fun anyPaired(c: Context): Boolean = File(c.filesDir, "trusted").length() > 0

        /**
         * Whether the tunnel may start by itself: on a TV, or while plugged in.
         * On battery, once it's stopped, it's off until the app is opened.
         */
        private fun unattended(c: Context): Boolean {
            if (c.packageManager.hasSystemFeature(PackageManager.FEATURE_LEANBACK)) return true
            // Sticky, so this only reads the last value. A receiver's own context
            // may not register one, even so.
            val battery = c.applicationContext
                .registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            return (battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0
        }

        /** "2 connected, 3 open connections", for the notification. */
        fun summary(s: JSONObject): String {
            val peers = s.optJSONArray("peers")
            var connected = 0
            var sessions = 0
            for (i in 0 until (peers?.length() ?: 0)) {
                val p = peers?.optJSONObject(i) ?: continue
                if (p.optInt("connections") > 0) connected++
                sessions += p.optInt("sessions")
            }
            if (connected == 0) return "Waiting for paired computers"
            val connections = if (sessions == 1) "open connection" else "open connections"
            return "$connected connected, $sessions $connections"
        }
    }

    /**
     * Starts the tunnel after a reboot or an update, if it has anyone to serve.
     * An update starts it even on battery, as it may have come through the tunnel.
     */
    class Start : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            if (!anyPaired(c)) return
            if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED && !unattended(c)) return
            c.startForegroundService(Intent(c, TunnelService::class.java))
        }
    }

    private val ui = Handler(Looper.getMainLooper())
    private val netChanged = Runnable { write("net") }
    private val restart = Runnable { start() }
    private val expire = Runnable {
        write("cancel")
        // With no computer paired, there's no one to serve.
        if (!anyPaired(this)) stopSelf()
    }
    private var proc: Process? = null
    private var stdin: OutputStream? = null
    private var restartDelay = 1000L
    private var net: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        running = this
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Tunnel", NotificationManager.IMPORTANCE_LOW)
        )
        ServiceCompat.startForeground(
            this,
            1,
            notification("Starting"),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        // iroh can't watch the network from a child process, so tell it.
        net = object : ConnectivityManager.NetworkCallback() {
            private fun changed() {
                ui.removeCallbacks(netChanged)
                ui.postDelayed(netChanged, 1000)
            }

            override fun onAvailable(n: Network) = changed()
            override fun onLost(n: Network) = changed()
            override fun onLinkPropertiesChanged(n: Network, p: LinkProperties) = changed()
        }.also {
            getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(it, ui)
        }
        start()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // No intent means Android killed it and is starting it again. It may have
        // been unplugged since it was last started.
        if (intent == null && !unattended(this)) {
            stopSelf()
            return START_NOT_STICKY
        }
        intent?.getStringExtra("cmd")?.let(::write)
        return if (unattended(this)) START_STICKY else START_NOT_STICKY
    }

    override fun onDestroy() {
        running = null
        state = null
        ui.removeCallbacksAndMessages(null)
        net?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        val p = proc
        proc = null
        if (p != null) {
            // Closing stdin lets it say goodbye to connected computers; then it's killed.
            try {
                stdin?.close()
            } catch (_: IOException) {
            }
            thread("tunnel-stop") {
                try {
                    if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroy()
                } catch (_: InterruptedException) {
                    p.destroy()
                }
            }
        }
        listener?.onState(null)
        super.onDestroy()
    }

    override fun onBind(intent: Intent): IBinder? = null

    private fun start() {
        val bin = "${applicationInfo.nativeLibraryDir}/libiroh_adb.so"
        val name = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME)
            ?.takeIf { it.isNotEmpty() } ?: Build.MODEL
        // Relay settings live where adb push can put them, as the app's own
        // files can't be reached without root: /sdcard/Android/data/<pkg>/files.
        val relays = File(getExternalFilesDir(null) ?: filesDir, "relay.env")
        val p = try {
            ProcessBuilder(bin, "device", filesDir.path, name, relays.path).start()
        } catch (e: IOException) {
            Log.e(TAG, "starting the tunnel", e)
            exited(null)
            return
        }
        proc = p
        stdin = p.outputStream
        thread("tunnel-log") {
            try {
                reader(p.errorStream).useLines { lines -> lines.forEach { Log.i(TAG, it) } }
            } catch (_: IOException) {
            }
        }
        thread("tunnel") {
            try {
                reader(p.inputStream).useLines { lines ->
                    lines.forEach { line ->
                        try {
                            val s = JSONObject(line)
                            ui.post { update(p, s) }
                        } catch (e: JSONException) {
                            Log.w(TAG, "bad state: $line", e)
                        }
                    }
                }
            } catch (_: IOException) {
            }
            try {
                Log.w(TAG, "tunnel exited: ${p.waitFor()}")
            } catch (_: InterruptedException) {
            }
            ui.post { exited(p) }
        }
    }

    /** Restarts a tunnel that died, waiting longer each time it keeps dying. */
    private fun exited(p: Process?) {
        if (running !== this || proc !== p) return
        proc = null
        stdin = null
        state = null
        ui.postDelayed(restart, restartDelay)
        restartDelay = minOf(restartDelay * 2, TimeUnit.MINUTES.toMillis(5))
    }

    private fun update(p: Process, s: JSONObject) {
        if (proc !== p) return
        state = s
        restartDelay = 1000L
        getSystemService(NotificationManager::class.java).notify(1, notification(summary(s)))
        listener?.onState(s)
    }

    private fun write(cmd: String) {
        val out = stdin ?: return
        try {
            out.write((cmd + "\n").toByteArray(StandardCharsets.UTF_8))
            out.flush()
        } catch (e: IOException) {
            Log.w(TAG, "writing $cmd", e)
        }
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle("Iroh ADB")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }
}

private fun thread(name: String, r: Runnable) {
    Thread(r, name).apply { isDaemon = true }.start()
}

private fun reader(inStream: InputStream): BufferedReader =
    BufferedReader(InputStreamReader(inStream, StandardCharsets.UTF_8))
