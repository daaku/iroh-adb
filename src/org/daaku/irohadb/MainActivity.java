package org.daaku.irohadb;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Typeface;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.window.OnBackInvokedDispatcher;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The one screen, for TVs and phones alike. With no computer paired it shows
 * a pairing code; otherwise it lists them, with a button for a new code.
 */
public class MainActivity extends Activity implements TunnelService.Listener {
    private static final int BG = 0xFF101014, BLUE = 0xFF2F6FDE, BUTTON = 0xFF2A2A33, WHITE = 0xFFFFFFFF,
            MUTED = 0xFFA0A0A8, GREEN = 0xFF5BD68A, RED = 0xFFFF6B6B, YELLOW = 0xFFFFC857;

    private final Handler ui = new Handler(Looper.getMainLooper());
    // While it's on screen, check now and then that adb is still listening.
    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            TunnelService.send(MainActivity.this, "status");
            ui.postDelayed(this, 5000);
        }
    };
    private JSONObject state;
    /** Showing a pairing code, or about to; and whether it has come yet. */
    private boolean pairing, codeShown;
    /** What's on screen, so an unchanged state isn't drawn again. */
    private String drawn;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        TunnelService.listener = this;
        ui.post(poll);
        onState(TunnelService.state);
    }

    @Override
    protected void onStop() {
        super.onStop();
        TunnelService.listener = null;
        ui.removeCallbacks(poll);
        // A code is only good while it's on screen.
        if (pairing) TunnelService.send(this, "cancel");
        pairing = codeShown = false;
        drawn = null;
        if (!TunnelService.anyPaired(this)) TunnelService.stop(this);
    }

    @Override
    public void onConfigurationChanged(Configuration c) {
        super.onConfigurationChanged(c);
        drawn = null;
        render();
    }

    @Override
    @SuppressWarnings("deprecation") // the API 33+ path is the callback in onCreate
    public void onBackPressed() {
        back();
    }

    @SuppressWarnings("deprecation") // the system's own Back, on every API level
    private void back() {
        if (pairing && peers().length() > 0) {
            TunnelService.send(this, "cancel");
            pairing = codeShown = false;
            render();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    public void onState(JSONObject s) {
        state = s;
        if (s != null) {
            if (!s.isNull("pair")) {
                pairing = codeShown = true;
            } else if (codeShown) {
                // The code was used, or dropped.
                pairing = codeShown = false;
            }
            if (!pairing && peers().length() == 0) {
                pairing = true;
                TunnelService.send(this, "pair");
            }
        }
        render();
    }

    private JSONArray peers() {
        JSONArray peers = state == null ? null : state.optJSONArray("peers");
        return peers == null ? new JSONArray() : peers;
    }

    // drawing

    private void render() {
        Configuration conf = getResources().getConfiguration();
        String key = state + " " + pairing + " " + conf.orientation + " " + conf.screenWidthDp;
        if (key.equals(drawn)) return;
        drawn = key;
        View focused = getCurrentFocus();
        Object focus = focused == null ? null : focused.getTag();

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(conf.screenWidthDp >= 600 ? 48 : 20);
        col.setPadding(pad, dp(24), pad, dp(24));
        TextView title = text("Iroh ADB", 28, WHITE);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        col.addView(title);

        if (state == null) {
            col.addView(text("Starting…", 18, MUTED));
        } else {
            int adb = state.optInt("adb");
            String name = state.optString("name");
            String named = name + " · " + state.optString("version");
            col.addView(text(adb > 0 ? named + " · adb on port " + adb : named, 16, MUTED));
            String relay = state.isNull("relay") ? null : state.optString("relay");
            col.addView(text(relay == null ? "No relay yet" : "Relay " + host(relay), 14, MUTED));
            if (adb == 0) col.addView(text(adbOff(state.optJSONObject("wireless"), name), 16, RED));
            JSONArray peers = peers();
            if (pairing) col.addView(pairing(state.optJSONObject("pair"), conf));
            // Cancel goes under the code, so the D-pad's focus on it keeps the
            // code in view, however many devices are paired.
            if (pairing && peers.length() > 0) col.addView(button("Cancel", this::back));
            if (peers.length() > 0) {
                TextView h = text("Paired devices", 20, WHITE);
                h.setTypeface(Typeface.DEFAULT_BOLD);
                h.setPadding(0, dp(24), 0, dp(8));
                col.addView(h);
                for (int i = 0; i < peers.length(); i++) col.addView(peer(peers.optJSONObject(i)));
                if (!pairing) col.addView(button("Pair Device", () -> {
                    pairing = true;
                    TunnelService.send(this, "pair");
                    render();
                }));
            }
        }
        // TVs dim to a screensaver; keep the code up while it's needed.
        if (pairing) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        scroll.setFitsSystemWindows(true);
        scroll.addView(col);
        setContentView(scroll);
        // Keep D-pad focus where it was, as rows are redrawn.
        View again = focus == null ? null : scroll.findViewWithTag(focus);
        if (again != null) again.requestFocus();
        // The code is at the top: show it, after focus has scrolled where it would.
        if (pairing) scroll.post(() -> scroll.scrollTo(0, 0));
    }

    /** The QR code, beside its instructions when there's room, else above them. */
    private View pairing(JSONObject pair, Configuration conf) {
        if (pair == null) return text("\nMaking a pairing code…", 18, MUTED);
        boolean wide = conf.orientation == Configuration.ORIENTATION_LANDSCAPE;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(wide ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        box.setPadding(0, dp(16), 0, 0);

        ImageView qr = new ImageView(this);
        qr.setImageDrawable(qr(pair));
        qr.setScaleType(ImageView.ScaleType.FIT_XY);
        int side = Math.round(dp(Math.min(conf.screenWidthDp, conf.screenHeightDp)) * (wide ? 0.55f : 0.8f));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(side, side);
        lp.setMargins(0, 0, dp(32), dp(16));
        box.addView(qr, lp);

        LinearLayout steps = new LinearLayout(this);
        steps.setOrientation(LinearLayout.VERTICAL);
        TextView h = text("Pair a computer", 22, WHITE);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        steps.addView(h);
        steps.addView(text("\nScan this code from the computer, or photograph it and decode it there."
                + " It holds the command to run:\n", 16, MUTED));
        TextView cmd = text(pair.optString("text"), 15, WHITE);
        cmd.setTypeface(Typeface.MONOSPACE);
        cmd.setTextIsSelectable(true);
        steps.addView(cmd);
        steps.addView(text("\nThe code works once. While iroh-adb host runs on the computer, this device"
                + " shows up in adb devices.", 16, MUTED));
        box.addView(steps, new LinearLayout.LayoutParams(0, -2, 1));
        if (!wide) steps.setLayoutParams(new LinearLayout.LayoutParams(-1, -2));
        return box;
    }

    /** Draws the tunnel's QR modules, a pixel each, with the 4-module margin readers need. */
    private BitmapDrawable qr(JSONObject pair) {
        int n = pair.optInt("size"), q = 4;
        String bits = pair.optString("qr");
        Bitmap b = Bitmap.createBitmap(n + 2 * q, n + 2 * q, Bitmap.Config.ARGB_8888);
        b.eraseColor(WHITE);
        for (int y = 0; y < n; y++) {
            for (int x = 0; x < n; x++) {
                if (bits.charAt(y * n + x) == '1') b.setPixel(x + q, y + q, 0xFF000000);
            }
        }
        BitmapDrawable d = new BitmapDrawable(getResources(), b);
        d.setFilterBitmap(false); // sharp squares, not a blur
        return d;
    }

    private View peer(JSONObject p) {
        String id = p.optString("id"), name = p.optString("name");
        int connections = p.optInt("connections"), sessions = p.optInt("sessions");
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(dp(16), dp(10), dp(16), dp(10));
        row.setFocusable(true);
        row.setTag("peer " + id);
        row.setBackground(background(0));
        row.addView(text(name, 20, WHITE));
        TextView status = connections > 0
                ? text("Connected · " + versions(p.optJSONArray("versions"))
                        + " · " + sessions + (sessions == 1 ? " adb session" : " adb sessions"), 16, GREEN)
                : text("Not connected", 16, MUTED);
        row.addView(onFocusWhite(status));
        JSONArray paths = p.optJSONArray("paths");
        for (int i = 0; paths != null && i < paths.length(); i++) row.addView(onFocusWhite(path(paths.optJSONObject(i))));
        row.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle("Remove " + name + "?")
                .setMessage("It'll be disconnected, and can't connect again until it pairs again.")
                .setPositiveButton("Remove", (d, w) -> TunnelService.send(this, "forget " + id))
                .setNegativeButton("Keep", null)
                .show());
        return row;
    }

    /** Which versions a computer's connections are from: "2 from v0.4.1, 1 from v0.4.0". */
    private static String versions(JSONArray versions) {
        java.util.Map<String, Integer> counts = new java.util.LinkedHashMap<>();
        for (int i = 0; versions != null && i < versions.length(); i++) {
            String v = versions.optString(i);
            counts.merge(v.equals("?") ? "an unknown version" : v, 1, Integer::sum);
        }
        StringBuilder out = new StringBuilder();
        for (java.util.Map.Entry<String, Integer> e : counts.entrySet()) {
            if (out.length() > 0) out.append(", ");
            out.append(e.getValue()).append(" from ").append(e.getKey());
        }
        return out.toString();
    }

    /** How a connection goes: "Direct · 192.168.1.7:41641 · 4 ms", or through which relay. */
    private TextView path(JSONObject path) {
        String addr = path.isNull("addr") ? null : path.optString("addr");
        if (addr == null) return text("Finding a path…", 14, MUTED);
        String rtt = " · " + path.optLong("rtt") + " ms";
        return path.optBoolean("direct")
                ? text("Direct · " + addr + rtt, 14, GREEN)
                : text("Relayed via " + host(addr) + rtt, 14, YELLOW);
    }

    /** A relay URL as its host: https://relay.example.com./ is relay.example.com. */
    private static String host(String url) {
        String h = url.replaceFirst("^[a-z]+://", "");
        while (h.endsWith("/") || h.endsWith(".")) h = h.substring(0, h.length() - 1);
        return h;
    }

    /** White on the focus highlight, which would swallow the color. */
    private static TextView onFocusWhite(TextView t) {
        t.setTextColor(new ColorStateList(new int[][] {{android.R.attr.state_focused}, {}},
                new int[] {WHITE, t.getCurrentTextColor()}));
        t.setDuplicateParentStateEnabled(true);
        return t;
    }

    private View button(String label, Runnable action) {
        TextView b = text(label, 18, WHITE);
        b.setPadding(dp(24), dp(12), dp(24), dp(12));
        b.setFocusable(true);
        b.setTag("button");
        b.setBackground(background(BUTTON));
        b.setOnClickListener(v -> action.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.setMargins(0, dp(16), 0, 0);
        b.setLayoutParams(lp);
        return b;
    }

    /** Blue when focused or pressed, so it's clear where the D-pad is. */
    private StateListDrawable background(int normal) {
        StateListDrawable d = new StateListDrawable();
        d.addState(new int[] {android.R.attr.state_focused}, rounded(BLUE));
        d.addState(new int[] {android.R.attr.state_pressed}, rounded(BLUE));
        d.addState(new int[0], rounded(normal));
        return d;
    }

    private GradientDrawable rounded(int color) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(8));
        return g;
    }

    /** Why adb isn't reachable, and what to do about it. */
    private static String adbOff(JSONObject wireless, String name) {
        if (wireless == null || !wireless.optBoolean("paired")) {
            return "adb isn't listening on the network. To turn it on now and after every reboot:"
                    + " in Developer options, turn on Wireless debugging and open \"Pair device"
                    + " with pairing code\". Then on a paired computer, run:\n"
                    + "iroh-adb wireless \"" + name + "\" CODE";
        }
        String error = wireless.isNull("error") ? null : wireless.optString("error");
        if (error == null) return "Turning on adb's network port through Wireless debugging…";
        return "adb isn't listening on the network, and turning it on failed: " + error
                + ". It retries every half a minute while Wireless debugging is on.";
    }

    private TextView text(CharSequence s, float sp, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        return t;
    }

    private int dp(float v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
