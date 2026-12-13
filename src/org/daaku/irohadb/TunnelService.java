package org.daaku.irohadb;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Runs the tunnel: lib/<abi>/libiroh_adb.so from the APK, which Android
 * extracts to the one place an app may run programs from. It reads commands
 * on stdin and prints its state as a line of JSON on stdout each time it
 * changes; see device() in main.rs. A foreground service, so Android lets it
 * run while other apps are open, but it holds no wake lock: when the device
 * sleeps, so does the tunnel.
 */
public class TunnelService extends Service {
    static final String TAG = "iroh-adb";
    private static final String CHANNEL = "tunnel";

    /** Gets each new state, on the main thread. */
    interface Listener {
        void onState(JSONObject state);
    }

    static Listener listener;
    /** The last state the tunnel printed, or null before it has. */
    static JSONObject state;
    private static TunnelService running;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable netChanged = () -> write("net");
    private final Runnable restart = this::start;
    private Process proc;
    private OutputStream stdin;
    private long restartDelay = 1000;
    private ConnectivityManager.NetworkCallback net;

    /** Sends a command to the tunnel, starting it if need be. */
    static void send(Context c, String cmd) {
        if (running != null) {
            running.write(cmd);
        } else {
            c.startForegroundService(new Intent(c, TunnelService.class).putExtra("cmd", cmd));
        }
    }

    static void stop(Context c) {
        c.stopService(new Intent(c, TunnelService.class));
    }

    /** Whether any computer is paired: written by the tunnel, a line each. */
    static boolean anyPaired(Context c) {
        return new File(c.getFilesDir(), "trusted").length() > 0;
    }

    /** Starts the tunnel after a reboot or an update, if it has anyone to serve. */
    public static class Start extends BroadcastReceiver {
        @Override
        public void onReceive(Context c, Intent intent) {
            if (anyPaired(c)) c.startForegroundService(new Intent(c, TunnelService.class));
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        running = this;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Tunnel", NotificationManager.IMPORTANCE_LOW));
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification("Starting"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, notification("Starting"));
        }
        // iroh can't watch the network from a child process, so tell it.
        net = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network n) {
                changed();
            }

            @Override
            public void onLost(Network n) {
                changed();
            }

            @Override
            public void onLinkPropertiesChanged(Network n, LinkProperties p) {
                changed();
            }

            private void changed() {
                ui.removeCallbacks(netChanged);
                ui.postDelayed(netChanged, 1000);
            }
        };
        getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(net, ui);
        start();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String cmd = intent == null ? null : intent.getStringExtra("cmd");
        if (cmd != null) write(cmd);
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        running = null;
        state = null;
        ui.removeCallbacksAndMessages(null);
        getSystemService(ConnectivityManager.class).unregisterNetworkCallback(net);
        Process p = proc;
        proc = null;
        if (p != null) {
            // Closing stdin lets it say goodbye to connected computers; then it's killed.
            try {
                stdin.close();
            } catch (IOException ignored) {
            }
            new Thread(() -> {
                try {
                    if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroy();
                } catch (InterruptedException e) {
                    p.destroy();
                }
            }, "tunnel-stop").start();
        }
        if (listener != null) listener.onState(null);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void start() {
        String bin = getApplicationInfo().nativeLibraryDir + "/libiroh_adb.so";
        String name = Settings.Global.getString(getContentResolver(), Settings.Global.DEVICE_NAME);
        if (name == null || name.isEmpty()) name = Build.MODEL;
        // Relay settings live where adb push can put them, as the app's own
        // files can't be reached without root: /sdcard/Android/data/<pkg>/files.
        File ext = getExternalFilesDir(null);
        File relays = new File(ext != null ? ext : getFilesDir(), "relay.env");
        Process p;
        try {
            p = new ProcessBuilder(bin, "device", getFilesDir().getPath(), name, relays.getPath()).start();
        } catch (IOException e) {
            Log.e(TAG, "starting the tunnel", e);
            exited(null);
            return;
        }
        proc = p;
        stdin = p.getOutputStream();
        thread("tunnel-log", () -> {
            try (BufferedReader r = reader(p.getErrorStream())) {
                for (String line; (line = r.readLine()) != null; ) Log.i(TAG, line);
            } catch (IOException ignored) {
            }
        });
        thread("tunnel", () -> {
            try (BufferedReader r = reader(p.getInputStream())) {
                for (String line; (line = r.readLine()) != null; ) {
                    try {
                        JSONObject s = new JSONObject(line);
                        ui.post(() -> update(p, s));
                    } catch (JSONException e) {
                        Log.w(TAG, "bad state: " + line, e);
                    }
                }
            } catch (IOException ignored) {
            }
            try {
                Log.w(TAG, "tunnel exited: " + p.waitFor());
            } catch (InterruptedException ignored) {
            }
            ui.post(() -> exited(p));
        });
    }

    /** Restarts a tunnel that died, waiting longer each time it keeps dying. */
    private void exited(Process p) {
        if (running != this || proc != p) return;
        proc = null;
        stdin = null;
        state = null;
        ui.postDelayed(restart, restartDelay);
        restartDelay = Math.min(restartDelay * 2, TimeUnit.MINUTES.toMillis(5));
    }

    private void update(Process p, JSONObject s) {
        if (proc != p) return;
        state = s;
        restartDelay = 1000;
        getSystemService(NotificationManager.class).notify(1, notification(summary(s)));
        if (listener != null) listener.onState(s);
    }

    private void write(String cmd) {
        if (stdin == null) return;
        try {
            stdin.write((cmd + "\n").getBytes(StandardCharsets.UTF_8));
            stdin.flush();
        } catch (IOException e) {
            Log.w(TAG, "writing " + cmd, e);
        }
    }

    /** "2 connected, 3 open connections", for the notification. */
    static String summary(JSONObject s) {
        JSONArray peers = s.optJSONArray("peers");
        int connected = 0, sessions = 0;
        for (int i = 0; peers != null && i < peers.length(); i++) {
            JSONObject p = peers.optJSONObject(i);
            if (p.optInt("connections") > 0) connected++;
            sessions += p.optInt("sessions");
        }
        if (connected == 0) return "Waiting for paired computers";
        return connected + " connected, " + sessions + (sessions == 1 ? " open connection" : " open connections");
    }

    private Notification notification(String text) {
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle("Iroh ADB")
                .setContentText(text)
                .setContentIntent(open)
                .setOngoing(true)
                .build();
    }

    private static void thread(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.start();
    }

    private static BufferedReader reader(InputStream in) {
        return new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
    }
}
