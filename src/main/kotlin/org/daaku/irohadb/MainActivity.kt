package org.daaku.irohadb

import android.app.Activity
import android.app.AlertDialog
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Typeface
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.StateListDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import org.json.JSONObject

/**
 * The one screen, for TVs and phones alike. With no computer paired it shows
 * a pairing code; otherwise it lists them, with a button for a new code.
 */
class MainActivity : Activity(), TunnelService.Listener {
    companion object {
        private const val BG = 0xFF101014.toInt()
        private const val BLUE = 0xFF2F6FDE.toInt()
        private const val BUTTON = 0xFF2A2A33.toInt()
        private const val WHITE = 0xFFFFFFFF.toInt()
        private const val MUTED = 0xFFA0A0A8.toInt()
        private const val GREEN = 0xFF5BD68A.toInt()
        private const val RED = 0xFFFF6B6B.toInt()
        private const val YELLOW = 0xFFFFC857.toInt()

        /** Which versions a computer's connections are from: "2 from v0.4.1, 1 from v0.4.0". */
        private fun versions(versions: JSONArray?): String {
            if (versions == null) return ""
            val counts = linkedMapOf<String, Int>()
            for (i in 0 until versions.length()) {
                val v = versions.optString(i)
                val label = if (v == "?") "an unknown version" else v
                counts[label] = (counts[label] ?: 0) + 1
            }
            return counts.entries.joinToString(", ") { (v, n) -> "$n from $v" }
        }

        /** A relay URL as its host: https://relay.example.com./ is relay.example.com. */
        private fun host(url: String): String {
            var h = url.replaceFirst(Regex("^[a-z]+://"), "")
            while (h.endsWith("/") || h.endsWith(".")) h = h.dropLast(1)
            return h
        }

        /** White on the focus highlight, which would swallow the color. */
        private fun onFocusWhite(t: TextView): TextView {
            t.setTextColor(
                ColorStateList(
                    arrayOf(intArrayOf(android.R.attr.state_focused), intArrayOf()),
                    intArrayOf(WHITE, t.currentTextColor)
                )
            )
            t.isDuplicateParentStateEnabled = true
            return t
        }

        /** Why adb isn't reachable, and what to do about it. */
        private fun adbOff(wireless: JSONObject?, name: String): String {
            if (wireless == null || !wireless.optBoolean("paired")) {
                return "adb isn't listening on the network. To turn it on now and after every reboot:" +
                    " in Developer options, turn on Wireless debugging and open \"Pair device" +
                    " with pairing code\". Then on a paired computer, run:\n" +
                    "iroh-adb wireless \"$name\" CODE"
            }
            val error = if (wireless.isNull("error")) null else wireless.optString("error")
            if (error == null) return "Turning on adb's network port through Wireless debugging…"
            return "adb isn't listening on the network, and turning it on failed: $error" +
                ". It retries every half a minute while Wireless debugging is on."
        }
    }

    private val ui = Handler(Looper.getMainLooper())
    // While it's on screen, check now and then that adb is still listening.
    private val poll = object : Runnable {
        override fun run() {
            TunnelService.send(this@MainActivity, "status")
            ui.postDelayed(this, 5000)
        }
    }
    private var state: JSONObject? = null
    /** Showing a pairing code, or about to; and whether it has come yet. */
    private var pairing = false
    private var codeShown = false
    /** What's on screen, so an unchanged state isn't drawn again. */
    private var drawn: String? = null

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) { back() }
        }
    }

    override fun onStart() {
        super.onStart()
        TunnelService.listener = this
        ui.post(poll)
        onState(TunnelService.state)
    }

    override fun onStop() {
        super.onStop()
        TunnelService.listener = null
        ui.removeCallbacks(poll)
        // A code is only good while it's on screen.
        if (pairing) TunnelService.send(this, "cancel")
        pairing = false
        codeShown = false
        drawn = null
        if (!TunnelService.anyPaired(this)) TunnelService.stop(this)
    }

    override fun onConfigurationChanged(c: Configuration) {
        super.onConfigurationChanged(c)
        drawn = null
        render()
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION") // the API 33+ path is the callback in onCreate
    override fun onBackPressed() {
        back()
    }

    @Suppress("DEPRECATION") // the system's own Back, on every API level
    private fun back() {
        if (pairing && peers().length() > 0) {
            TunnelService.send(this, "cancel")
            pairing = false
            codeShown = false
            render()
        } else {
            super.onBackPressed()
        }
    }

    override fun onState(state: JSONObject?) {
        this.state = state
        if (state != null) {
            if (!state.isNull("pair")) {
                pairing = true
                codeShown = true
            } else if (codeShown) {
                // The code was used, or dropped.
                pairing = false
                codeShown = false
            }
            if (!pairing && peers().length() == 0) {
                pairing = true
                TunnelService.send(this, "pair")
            }
        }
        render()
    }

    private fun peers(): JSONArray =
        state?.optJSONArray("peers") ?: JSONArray()

    // drawing

    private fun render() {
        val conf = resources.configuration
        val key = "$state $pairing ${conf.orientation} ${conf.screenWidthDp}"
        if (key == drawn) return
        drawn = key
        val focus = currentFocus?.tag

        val col = LinearLayout(this)
        col.orientation = LinearLayout.VERTICAL
        val pad = dp(if (conf.screenWidthDp >= 600) 48 else 20)
        col.setPadding(pad, dp(24), pad, dp(24))
        val title = text("Iroh ADB", 28f, WHITE)
        title.typeface = Typeface.DEFAULT_BOLD
        col.addView(title)

        val s = state
        if (s == null) {
            col.addView(text("Starting…", 18f, MUTED))
        } else {
            val adb = s.optInt("adb")
            val name = s.optString("name")
            val named = "$name · ${s.optString("version")}"
            col.addView(text(if (adb > 0) "$named · adb on port $adb" else named, 16f, MUTED))
            val relay = if (s.isNull("relay")) null else s.optString("relay")
            col.addView(text(if (relay == null) "No relay yet" else "Relay ${host(relay)}", 14f, MUTED))
            if (adb == 0) col.addView(text(adbOff(s.optJSONObject("wireless"), name), 16f, RED))
            val peers = peers()
            if (pairing) col.addView(pairingView(s.optJSONObject("pair"), conf))
            // Cancel goes under the code, so the D-pad's focus on it keeps the
            // code in view, however many devices are paired.
            if (pairing && peers.length() > 0) col.addView(button("Cancel") { back() })
            if (peers.length() > 0) {
                val h = text("Paired devices", 20f, WHITE)
                h.typeface = Typeface.DEFAULT_BOLD
                h.setPadding(0, dp(24), 0, dp(8))
                col.addView(h)
                for (i in 0 until peers.length()) {
                    peers.optJSONObject(i)?.let { col.addView(peer(it)) }
                }
                if (!pairing) {
                    col.addView(button("Pair Device") {
                        pairing = true
                        TunnelService.send(this, "pair")
                        render()
                    })
                }
            }
        }
        // TVs dim to a screensaver; keep the code up while it's needed.
        if (pairing) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }

        val scroll = ScrollView(this)
        scroll.setBackgroundColor(BG)
        scroll.fitsSystemWindows = true
        scroll.addView(col)
        setContentView(scroll)
        // Keep D-pad focus where it was, as rows are redrawn.
        val again = focus?.let { scroll.findViewWithTag<View>(it) }
        again?.requestFocus()
        // The code is at the top: show it, after focus has scrolled where it would.
        if (pairing) scroll.post { scroll.scrollTo(0, 0) }
    }

    /** The QR code, beside its instructions when there's room, else above them. */
    private fun pairingView(pair: JSONObject?, conf: Configuration): View {
        if (pair == null) return text("\nMaking a pairing code…", 18f, MUTED)
        val wide = conf.orientation == Configuration.ORIENTATION_LANDSCAPE
        val box = LinearLayout(this)
        box.orientation = if (wide) LinearLayout.HORIZONTAL else LinearLayout.VERTICAL
        box.gravity = Gravity.CENTER_VERTICAL
        box.setPadding(0, dp(16), 0, 0)

        val qr = ImageView(this)
        qr.setImageDrawable(qr(pair))
        qr.scaleType = ImageView.ScaleType.FIT_XY
        val side = Math.round(dp(Math.min(conf.screenWidthDp, conf.screenHeightDp)) * (if (wide) 0.55f else 0.8f))
        val lp = LinearLayout.LayoutParams(side, side)
        lp.setMargins(0, 0, dp(32), dp(16))
        box.addView(qr, lp)

        val steps = LinearLayout(this)
        steps.orientation = LinearLayout.VERTICAL
        val h = text("Pair a computer", 22f, WHITE)
        h.typeface = Typeface.DEFAULT_BOLD
        steps.addView(h)
        steps.addView(
            text(
                "\nScan this code from the computer, or photograph it and decode it there." +
                    " It holds the command to run:\n",
                16f,
                MUTED
            )
        )
        val cmd = text(pair.optString("text"), 15f, WHITE)
        cmd.typeface = Typeface.MONOSPACE
        cmd.setTextIsSelectable(true)
        steps.addView(cmd)
        steps.addView(
            text(
                "\nThe code works once. While iroh-adb host runs on the computer, this device" +
                    " shows up in adb devices.",
                16f,
                MUTED
            )
        )
        box.addView(steps, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        if (!wide) steps.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        )
        return box
    }

    /** Draws the tunnel's QR modules, a pixel each, with the 4-module margin readers need. */
    private fun qr(pair: JSONObject): BitmapDrawable {
        val n = pair.optInt("size")
        val q = 4
        val bits = pair.optString("qr")
        val b = Bitmap.createBitmap(n + 2 * q, n + 2 * q, Bitmap.Config.ARGB_8888)
        b.eraseColor(WHITE)
        for (y in 0 until n) {
            for (x in 0 until n) {
                if (bits[y * n + x] == '1') b.setPixel(x + q, y + q, 0xFF000000.toInt())
            }
        }
        val d = BitmapDrawable(resources, b)
        d.isFilterBitmap = false // sharp squares, not a blur
        return d
    }

    private fun peer(p: JSONObject): View {
        val id = p.optString("id")
        val name = p.optString("name")
        val connections = p.optInt("connections")
        val sessions = p.optInt("sessions")
        val row = LinearLayout(this)
        row.orientation = LinearLayout.VERTICAL
        row.setPadding(dp(16), dp(10), dp(16), dp(10))
        row.isFocusable = true
        row.tag = "peer $id"
        row.background = background(0)
        row.addView(text(name, 20f, WHITE))
        val status = if (connections > 0) {
            val s = if (sessions == 1) "adb session" else "adb sessions"
            text("Connected · ${versions(p.optJSONArray("versions"))} · $sessions $s", 16f, GREEN)
        } else {
            text("Not connected", 16f, MUTED)
        }
        row.addView(onFocusWhite(status))
        val paths = p.optJSONArray("paths")
        for (i in 0 until (paths?.length() ?: 0)) {
            paths?.optJSONObject(i)?.let { row.addView(onFocusWhite(path(it))) }
        }
        row.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Remove $name?")
                .setMessage("It'll be disconnected, and can't connect again until it pairs again.")
                .setPositiveButton("Remove") { _, _ -> TunnelService.send(this, "forget $id") }
                .setNegativeButton("Keep", null)
                .show()
        }
        return row
    }

    /** How a connection goes: "Direct · 192.168.1.7:41641 · 4 ms", or through which relay. */
    private fun path(path: JSONObject): TextView {
        val addr = if (path.isNull("addr")) null else path.optString("addr")
        if (addr == null) return text("Finding a path…", 14f, MUTED)
        val rtt = " · ${path.optLong("rtt")} ms"
        return if (path.optBoolean("direct")) {
            text("Direct · $addr$rtt", 14f, GREEN)
        } else {
            text("Relayed via ${host(addr)}$rtt", 14f, YELLOW)
        }
    }

    private fun button(label: String, action: () -> Unit): View {
        val b = text(label, 18f, WHITE)
        b.setPadding(dp(24), dp(12), dp(24), dp(12))
        b.isFocusable = true
        b.tag = "button"
        b.background = background(BUTTON)
        b.setOnClickListener { action() }
        b.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { setMargins(0, dp(16), 0, 0) }
        return b
    }

    /** Blue when focused or pressed, so it's clear where the D-pad is. */
    private fun background(normal: Int): StateListDrawable = StateListDrawable().apply {
        addState(intArrayOf(android.R.attr.state_focused), rounded(BLUE))
        addState(intArrayOf(android.R.attr.state_pressed), rounded(BLUE))
        addState(intArrayOf(), rounded(normal))
    }

    private fun rounded(color: Int): GradientDrawable = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(8).toFloat()
    }

    private fun text(s: CharSequence, sp: Float, color: Int): TextView = TextView(this).apply {
        text = s
        textSize = sp
        setTextColor(color)
    }

    private fun dp(v: Int): Int = Math.round(v * resources.displayMetrics.density)
    private fun dp(v: Float): Int = Math.round(v * resources.displayMetrics.density)
}
