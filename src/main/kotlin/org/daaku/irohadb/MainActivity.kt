package org.daaku.irohadb

import android.Manifest
import android.content.res.Configuration
import android.graphics.Bitmap
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Window
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONArray
import org.json.JSONObject

private val BG = Color(0xFF101014)
private val BLUE = Color(0xFF2F6FDE)
private val BUTTON = Color(0xFF2A2A33)
private val WHITE = Color(0xFFFFFFFF)
private val MUTED = Color(0xFFA0A0A8)
private val GREEN = Color(0xFF5BD68A)
private val RED = Color(0xFFFF6B6B)
private val YELLOW = Color(0xFFFFC857)
private val DARK = darkColorScheme(
    primary = BLUE,
    background = BG,
    surface = Color(0xFF1A1A20),
    onSurface = WHITE,
    onBackground = WHITE,
)

/**
 * The one screen, for TVs and phones alike. With no computer paired it shows
 * a pairing code; otherwise it lists them, with a button for a new code.
 */
class MainActivity : ComponentActivity(), TunnelService.Listener {
    private val ui = Handler(Looper.getMainLooper())
    // While it's on screen, check now and then that adb is still listening.
    private val poll = object : Runnable {
        override fun run() {
            TunnelService.send(this@MainActivity, "status")
            ui.postDelayed(this, 5000)
        }
    }
    private var state by mutableStateOf<JSONObject?>(null)
    /** Showing a pairing code, or about to; and whether it has come yet. */
    private var pairing by mutableStateOf(false)
    private var codeShown = false
    // Once allowed, have the tunnel look for direct paths again.
    private val localNetwork =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) TunnelService.send(this, "net")
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Android 17 blocks the local network without this, leaving only the relay
        // to reach computers on it. Shows nothing if it's already granted.
        if (savedInstanceState == null && Build.VERSION.SDK_INT >= 37) {
            localNetwork.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        }
        val window = this.window
        setContent {
            MaterialTheme(colorScheme = DARK) {
                val s = state
                val pairCount = s?.optJSONArray("peers")?.length() ?: 0
                BackHandler(enabled = pairing && pairCount > 0) { cancelPairing() }
                KeepScreenOn(pairing, window)
                IrohAdbScreen(
                    state = s,
                    pairing = pairing,
                    onPair = ::requestPairing,
                    onCancel = ::cancelPairing,
                    onForget = ::forget,
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        TunnelService.keepCode()
        TunnelService.listener = this
        ui.post(poll)
        onState(TunnelService.state)
    }

    override fun onStop() {
        super.onStop()
        TunnelService.listener = null
        ui.removeCallbacks(poll)
        // The pair command may be on its way to the computer through another
        // app, so its code stays good for a while.
        if (pairing || !TunnelService.anyPaired(this)) TunnelService.expireCode()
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
            if (!pairing && (state.optJSONArray("peers")?.length() ?: 0) == 0) {
                pairing = true
                TunnelService.send(this, "pair")
            }
        }
    }

    private fun requestPairing() {
        pairing = true
        TunnelService.send(this, "pair")
    }

    private fun cancelPairing() {
        TunnelService.send(this, "cancel")
        pairing = false
        codeShown = false
    }

    private fun forget(id: String) {
        TunnelService.send(this, "forget $id")
    }
}

@Composable
private fun KeepScreenOn(on: Boolean, window: Window) {
    DisposableEffect(on) {
        if (on) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        onDispose { window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
    }
}

@Composable
private fun IrohAdbScreen(
    state: JSONObject?,
    pairing: Boolean,
    onPair: () -> Unit,
    onCancel: () -> Unit,
    onForget: (String) -> Unit,
) {
    val conf = LocalConfiguration.current
    val scroll = rememberScrollState()
    var removeTarget by remember { mutableStateOf<JSONObject?>(null) }
    LaunchedEffect(pairing) {
        if (pairing) scroll.scrollTo(0)
    }

    Column(
        Modifier
            .fillMaxSize()
            .background(BG)
            .verticalScroll(scroll)
            .safeDrawingPadding()
            .padding(horizontal = if (conf.screenWidthDp >= 600) 48.dp else 20.dp, vertical = 24.dp)
    ) {
        Text("Iroh ADB", color = WHITE, fontSize = 28.sp, fontWeight = FontWeight.Bold)
        if (state == null) {
            Text("Starting…", color = MUTED, fontSize = 18.sp)
        } else {
            val adb = state.optInt("adb")
            val name = state.optString("name")
            val named = "$name · ${state.optString("version")}"
            Text(if (adb > 0) "$named · adb on port $adb" else named, color = MUTED, fontSize = 16.sp)
            val relay = if (state.isNull("relay")) null else state.optString("relay")
            Text(if (relay == null) "No relay yet" else "Relay ${host(relay)}", color = MUTED, fontSize = 14.sp)
            if (adb == 0) Text(adbOff(state.optJSONObject("wireless"), name), color = RED, fontSize = 16.sp)
            val peers = state.optJSONArray("peers") ?: JSONArray()
            if (pairing) PairingView(state.optJSONObject("pair"))
            // Cancel goes under the code, so the D-pad's focus on it keeps the
            // code in view, however many devices are paired.
            if (pairing && peers.length() > 0) AppButton("Cancel", onCancel)
            if (peers.length() > 0) {
                Text(
                    "Paired devices",
                    color = WHITE,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(top = 24.dp, bottom = 8.dp),
                )
                for (i in 0 until peers.length()) {
                    peers.optJSONObject(i)?.let { p ->
                        key(p.optString("id")) {
                            PeerRow(p, onRemove = { removeTarget = p })
                        }
                    }
                }
                if (!pairing) AppButton("Pair Device", onPair)
            }
        }
    }

    removeTarget?.let { p ->
        val name = p.optString("name")
        AlertDialog(
            onDismissRequest = { removeTarget = null },
            title = { Text("Remove $name?") },
            text = { Text("It'll be disconnected, and can't connect again until it pairs again.") },
            confirmButton = {
                TextButton(onClick = {
                    removeTarget = null
                    onForget(p.optString("id"))
                }) { Text("Remove") }
            },
            dismissButton = {
                TextButton(onClick = { removeTarget = null }) { Text("Keep") }
            },
        )
    }
}

/** The QR code, beside its instructions when there's room, else above them. */
@Composable
private fun PairingView(pair: JSONObject?) {
    if (pair == null) {
        Text("\nMaking a pairing code…", color = MUTED, fontSize = 18.sp)
        return
    }
    val conf = LocalConfiguration.current
    val wide = conf.orientation == Configuration.ORIENTATION_LANDSCAPE
    val side = (minOf(conf.screenWidthDp, conf.screenHeightDp) * if (wide) 0.55f else 0.8f).dp
    val qrModifier = Modifier.padding(end = 32.dp, bottom = 16.dp).size(side)
    if (wide) {
        Row(Modifier.padding(top = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            QrImage(pair, qrModifier)
            PairingSteps(pair, Modifier.weight(1f))
        }
    } else {
        Column(Modifier.padding(top = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            QrImage(pair, qrModifier)
            PairingSteps(pair, Modifier.fillMaxWidth())
        }
    }
}

@Composable
private fun PairingSteps(pair: JSONObject, modifier: Modifier = Modifier) {
    Column(modifier) {
        Text("Pair a computer", color = WHITE, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(
            "\nScan this code from the computer, or photograph it and decode it there." +
                " It holds the command to run:\n",
            color = MUTED,
            fontSize = 16.sp,
        )
        SelectionContainer {
            Text(
                pair.optString("text"),
                color = WHITE,
                fontSize = 15.sp,
                fontFamily = FontFamily.Monospace,
            )
        }
        Text(
            "\nThe code works once. While iroh-adb host runs on the computer, this device" +
                " shows up in adb devices.",
            color = MUTED,
            fontSize = 16.sp,
        )
    }
}

/** Draws the tunnel's QR modules, a pixel each, with the 4-module margin readers need. */
@Composable
private fun QrImage(pair: JSONObject, modifier: Modifier = Modifier) {
    val n = pair.optInt("size")
    val bits = pair.optString("qr")
    val image = remember(n, bits) {
        val q = 4
        val b = Bitmap.createBitmap(n + 2 * q, n + 2 * q, Bitmap.Config.ARGB_8888)
        b.eraseColor(android.graphics.Color.WHITE)
        for (y in 0 until n) {
            for (x in 0 until n) {
                if (bits[y * n + x] == '1') b.setPixel(x + q, y + q, android.graphics.Color.BLACK)
            }
        }
        b.asImageBitmap()
    }
    Image(image, null, modifier, contentScale = ContentScale.FillBounds, filterQuality = FilterQuality.None)
}

@Composable
private fun PeerRow(p: JSONObject, onRemove: () -> Unit) {
    val name = p.optString("name")
    val connections = p.optInt("connections")
    val sessions = p.optInt("sessions")
    FocusableSurface(
        onClick = onRemove,
        modifier = Modifier.fillMaxWidth(),
    ) { focused ->
        Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
            Text(name, color = WHITE, fontSize = 20.sp)
            val statusColor = if (connections > 0) GREEN else MUTED
            val status = if (connections > 0) {
                val s = if (sessions == 1) "adb session" else "adb sessions"
                "Connected · ${versions(p.optJSONArray("versions"))} · $sessions $s"
            } else {
                "Not connected"
            }
            Text(status, color = if (focused) WHITE else statusColor, fontSize = 16.sp)
            val paths = p.optJSONArray("paths")
            for (i in 0 until (paths?.length() ?: 0)) {
                paths?.optJSONObject(i)?.let { path ->
                    val addr = if (path.isNull("addr")) null else path.optString("addr")
                    val rtt = " · ${path.optLong("rtt")} ms"
                    val (color, label) = when {
                        addr == null -> MUTED to "Finding a path…"
                        path.optBoolean("direct") -> GREEN to "Direct · $addr$rtt"
                        else -> YELLOW to "Relayed via ${host(addr)}$rtt"
                    }
                    Text(label, color = if (focused) WHITE else color, fontSize = 14.sp)
                }
            }
        }
    }
}

@Composable
private fun AppButton(label: String, onClick: () -> Unit) {
    FocusableSurface(
        onClick = onClick,
        modifier = Modifier.padding(top = 16.dp),
        normal = BUTTON,
    ) {
        Text(label, color = WHITE, fontSize = 18.sp, modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp))
    }
}

/** Blue when focused or pressed, so it's clear where the D-pad is. */
@Composable
private fun FocusableSurface(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    normal: Color = Color.Transparent,
    content: @Composable (focused: Boolean) -> Unit,
) {
    val source = remember { MutableInteractionSource() }
    val focused by source.collectIsFocusedAsState()
    val pressed by source.collectIsPressedAsState()
    val bg = if (focused || pressed) BLUE else normal
    Box(
        modifier
            .clip(RoundedCornerShape(8.dp))
            .background(bg)
            .clickable(interactionSource = source, indication = null) { onClick() }
    ) {
        content(focused)
    }
}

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
