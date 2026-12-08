package de.swfdtf.kage

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val ObsidianBg = Color(0xFF0D1117)
private val CardBg = Color(0xFF161B22)
private val CardBorder = Color(0xFF30363D)
private val QuantumBlue = Color(0xFF58A6FF)
private val EmeraldOk = Color(0xFF3FB950)
private val CrimsonErr = Color(0xFFF85149)

private val KageDarkScheme = darkColorScheme(
    primary = QuantumBlue,
    onPrimary = Color(0xFF050A12),
    secondary = EmeraldOk,
    background = ObsidianBg,
    surface = CardBg,
    onBackground = Color(0xFFE6EDF3),
    onSurface = Color(0xFFE6EDF3),
    error = CrimsonErr
)

data class IncomingShare(
    val text: String? = null,
    val fileBytes: ByteArray? = null,
    val fileName: String? = null
)

class MainActivity : FragmentActivity() {
    private lateinit var vault: KeyVault

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = KeyVault(applicationContext)
        applyScreenshotShield(vault.screenshotShieldEnabled)

        val incoming = extractIncomingShare(intent)

        setContent {
            MaterialTheme(colorScheme = KageDarkScheme) {
                Surface(modifier = Modifier.fillMaxSize(), color = ObsidianBg) {
                    KageMobileCockpit(
                        activity = this,
                        vault = vault,
                        initialShare = incoming,
                        onToggleScreenshotShield = { enabled ->
                            vault.screenshotShieldEnabled = enabled
                            applyScreenshotShield(enabled)
                        }
                    )
                }
            }
        }
    }

    private fun applyScreenshotShield(enabled: Boolean) {
        if (enabled) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun extractIncomingShare(intent: Intent?): IncomingShare? {
        if (intent?.action != Intent.ACTION_SEND) return null
        val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
        if (!sharedText.isNullOrBlank()) {
            return IncomingShare(text = sharedText)
        }
        val streamUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }
        if (streamUri != null) {
            val bytes = runCatching {
                contentResolver.openInputStream(streamUri)?.use { it.readBytes() }
            }.getOrNull()
            val name = queryUriFileName(this, streamUri) ?: "geteilt.bin"
            if (bytes != null) {
                return IncomingShare(fileBytes = bytes, fileName = name)
            }
        }
        return null
    }
}

private fun queryUriFileName(context: Context, uri: Uri): String? {
    return runCatching {
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
        }
    }.getOrNull()
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

@Composable
private fun KeySelectorDropdown(
    label: String,
    options: List<VaultEntry>,
    selectedFileName: String,
    allowNone: Boolean,
    onSelect: (String) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    val currentLabel = if (selectedFileName.isBlank()) {
        if (allowNone) "— Keiner (optional) —" else "— Bitte Schlüssel wählen —"
    } else {
        selectedFileName
    }

    Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(label, fontSize = 12.sp, color = Color(0xFF8B949E))
        Spacer(Modifier.height(2.dp))
        Box {
            OutlinedButton(
                onClick = { expanded = true },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(currentLabel, maxLines = 1)
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                if (allowNone) {
                    DropdownMenuItem(
                        text = { Text("— Keiner —") },
                        onClick = {
                            onSelect("")
                            expanded = false
                        }
                    )
                }
                for (entry in options) {
                    val subtitle = when (val inf = entry.inspection) {
                        is KeyInspection.PublicInfo -> "${entry.fileName} (${inf.fingerprint.take(14)}…)"
                        is KeyInspection.SecretInfo -> "${entry.fileName} (${inf.fingerprint.take(14)}…)"
                        is KeyInspection.VkageInfo -> "${entry.fileName} (${inf.remainingPad}/${inf.padCapacity} B frei)"
                    }
                    DropdownMenuItem(
                        text = { Text(subtitle) },
                        onClick = {
                            onSelect(entry.fileName)
                            expanded = false
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun KageMobileCockpit(
    activity: FragmentActivity,
    vault: KeyVault,
    initialShare: IncomingShare?,
    onToggleScreenshotShield: (Boolean) -> Unit
) {
    val scope = rememberCoroutineScope()
    var activeTab by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var statusTitle by remember { mutableStateOf<String?>(null) }
    var statusDetail by remember { mutableStateOf("") }
    var statusIsError by remember { mutableStateOf(false) }

    var entries by remember { mutableStateOf(vault.listEntries()) }
    fun refreshVault() {
        entries = vault.listEntries()
    }

    val pubKeys = entries.filter { it.extension == "pub" }
    val secKeys = entries.filter { it.extension == "sec" }
    val vkageKeys = entries.filter { it.extension == "vkage" }

    var biometricLock by remember { mutableStateOf(vault.biometricLockEnabled) }
    var screenshotShield by remember { mutableStateOf(vault.screenshotShieldEnabled) }

    // Tab 0: Tresor
    var newIdName by remember { mutableStateOf("mobil") }
    var newIdWithVkage by remember { mutableStateOf(true) }
    var newVkName by remember { mutableStateOf("shield") }
    var newVkPadBytes by remember { mutableIntStateOf(16384) }
    var newVkStrict by remember { mutableStateOf(true) }
    var newVkBurn by remember { mutableStateOf(false) }

    // Tab 1: Verschlüsseln
    var encFileMode by remember { mutableStateOf(false) }
    var encPureVkage by remember { mutableStateOf(false) }
    var encPub by remember { mutableStateOf(pubKeys.firstOrNull()?.fileName ?: "") }
    var encSenderSec by remember { mutableStateOf("") }
    var encVkage by remember { mutableStateOf(vkageKeys.firstOrNull()?.fileName ?: "") }
    var encBurnPad by remember { mutableStateOf(false) }
    var encTextIn by remember { mutableStateOf("") }
    var encArmorOut by remember { mutableStateOf("") }
    var encLoadedFileBytes by remember { mutableStateOf<ByteArray?>(null) }
    var encLoadedFileName by remember { mutableStateOf("") }
    var pendingSaveBytes by remember { mutableStateOf<ByteArray?>(null) }

    // Tab 2: Entschlüsseln
    var decFileMode by remember { mutableStateOf(false) }
    var decPureVkage by remember { mutableStateOf(false) }
    var decSec by remember { mutableStateOf(secKeys.firstOrNull()?.fileName ?: "") }
    var decSenderPub by remember { mutableStateOf("") }
    var decVkage by remember { mutableStateOf(vkageKeys.firstOrNull()?.fileName ?: "") }
    var decArmorIn by remember { mutableStateOf("") }
    var decTextOut by remember { mutableStateOf("") }
    var decSigBadge by remember { mutableStateOf<String?>(null) }
    var decLoadedFileBytes by remember { mutableStateOf<ByteArray?>(null) }
    var decLoadedFileName by remember { mutableStateOf("") }

    // Tab 3: Signieren & Prüfen
    var sigIsVerify by remember { mutableStateOf(false) }
    var sigFileMode by remember { mutableStateOf(false) }
    var sigAttached by remember { mutableStateOf(false) }
    var sigSec by remember { mutableStateOf(secKeys.firstOrNull()?.fileName ?: "") }
    var sigPub by remember { mutableStateOf(pubKeys.firstOrNull()?.fileName ?: "") }
    var sigVkage by remember { mutableStateOf("") }
    var sigTextIn by remember { mutableStateOf("") }
    var sigArmorBlock by remember { mutableStateOf("") }
    var sigVerifiedBadge by remember { mutableStateOf<String?>(null) }
    var sigFileBytes by remember { mutableStateOf<ByteArray?>(null) }
    var sigFileName by remember { mutableStateOf("") }
    var sigDetachedBytes by remember { mutableStateOf<ByteArray?>(null) }
    var sigDetachedName by remember { mutableStateOf("") }

    fun showOk(title: String, detail: String) {
        statusIsError = false
        statusTitle = title
        statusDetail = detail
    }

    fun showErr(title: String, detail: String) {
        statusIsError = true
        statusTitle = title
        statusDetail = detail
    }

    // Eingehende Android-Share-Daten automatisch ins passende Tab einsortieren
    LaunchedEffect(initialShare) {
        initialShare ?: return@LaunchedEffect
        initialShare.text?.let { txt ->
            val t = txt.trim()
            when {
                t.startsWith("-----BEGIN KAGE CIPHERTEXT-----") -> {
                    activeTab = 2
                    decFileMode = false
                    decArmorIn = t
                    showOk("Chiffretext empfangen", "Schlüssel wählen und auf Entschlüsseln tippen.")
                }
                t.startsWith("-----BEGIN KAGE SIGNED MESSAGE-----") -> {
                    activeTab = 3
                    sigIsVerify = true
                    sigFileMode = false
                    sigAttached = true
                    sigArmorBlock = t
                    showOk("Signiertes Paket empfangen", "Public Key wählen und Signatur prüfen.")
                }
                t.startsWith("-----BEGIN KAGE SIGNATURE-----") -> {
                    activeTab = 3
                    sigIsVerify = true
                    sigFileMode = false
                    sigAttached = false
                    sigArmorBlock = t
                    showOk("Signatur empfangen", "Originaltext ergänzen und prüfen.")
                }
                else -> {
                    activeTab = 1
                    encFileMode = false
                    encTextIn = txt
                    showOk("Text empfangen", "Bereit zum Verschlüsseln.")
                }
            }
        }
        if (initialShare.fileBytes != null && initialShare.fileName != null) {
            val fn = initialShare.fileName
            val bytes = initialShare.fileBytes
            if (fn.endsWith(".pub") || fn.endsWith(".sec") || fn.endsWith(".vkage")) {
                runCatching { vault.importKeyBytes(fn, bytes) }
                    .onSuccess { msg ->
                        refreshVault()
                        activeTab = 0
                        showOk("Schlüssel importiert", msg)
                    }
                    .onFailure { showErr("Import fehlgeschlagen", it.message ?: "Fehler") }
            } else if (fn.endsWith(".kage") || fn.endsWith(".vk")) {
                activeTab = 2
                decFileMode = true
                decLoadedFileBytes = bytes
                decLoadedFileName = fn
                showOk("Verschlüsselte Datei empfangen", "$fn (${bytes.size} Byte)")
            } else {
                activeTab = 1
                encFileMode = true
                encLoadedFileBytes = bytes
                encLoadedFileName = fn
                showOk("Datei zum Verschlüsseln geladen", "$fn (${bytes.size} Byte)")
            }
        }
    }

    // Android Storage-Access-Framework Launcher
    val saveDocumentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        val data = pendingSaveBytes
        if (uri != null && data != null) {
            runCatching {
                activity.contentResolver.openOutputStream(uri)?.use { it.write(data) }
            }.onSuccess {
                showOk("Datei gespeichert", "${data.size} Byte geschrieben.")
            }.onFailure {
                showErr("Speichern fehlgeschlagen", it.message ?: "Schreibfehler")
            }
        }
        pendingSaveBytes = null
    }

    val importKeyLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            val bytes = activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                ?: error("Datei konnte nicht gelesen werden")
            val name = queryUriFileName(activity, uri) ?: "importiert.pub"
            vault.importKeyBytes(name, bytes)
        }.onSuccess { msg ->
            refreshVault()
            showOk("Schlüssel importiert", msg)
        }.onFailure {
            showErr("Schlüssel-Import fehlgeschlagen", it.message ?: "Ungültige Datei")
        }
    }

    val autoSizeVkageFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            val len = activity.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: 0L
            val needed = KageNative.padNeededForLen(len.toInt().coerceAtLeast(1), true)
            newVkPadBytes = needed
            val fn = queryUriFileName(activity, uri) ?: "Datei"
            showOk("Shannon-Pad berechnet", "Für '$fn' ($len B) wurden $needed B Pad eingestellt.")
        }
    }

    val pickEncFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            encLoadedFileBytes = activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            encLoadedFileName = queryUriFileName(activity, uri) ?: "datei.bin"
        }
    }

    val pickDecFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            decLoadedFileBytes = activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            decLoadedFileName = queryUriFileName(activity, uri) ?: "geheim.kage"
        }
    }

    val pickSigFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            sigFileBytes = activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            sigFileName = queryUriFileName(activity, uri) ?: "dokument.bin"
        }
    }

    val pickDetachedSigLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        runCatching {
            sigDetachedBytes = activity.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            sigDetachedName = queryUriFileName(activity, uri) ?: "dokument.sig"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        // Kopfbereich
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(
                    "🌌 KAGE v0.5",
                    color = QuantumBlue,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    "ML-KEM-768 · ML-DSA-65 · V-KAGE v2 · 100 % Offline",
                    color = Color(0xFF8B949E),
                    fontSize = 11.sp
                )
            }
            if (busy) {
                CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
            }
        }

        // 4-Tab-Navigation
        TabRow(selectedTabIndex = activeTab, containerColor = CardBg) {
            listOf("🔑 Tresor", "🔒 Verschl.", "🔓 Entschl.", "✍️ Signatur").forEachIndexed { idx, title ->
                Tab(
                    selected = activeTab == idx,
                    onClick = { activeTab = idx },
                    text = { Text(title, fontSize = 12.sp, maxLines = 1) }
                )
            }
        }

        // Status-Banner
        statusTitle?.let { title ->
            val borderCol = if (statusIsError) CrimsonErr else EmeraldOk
            val bgCol = if (statusIsError) Color(0xFF2D1115) else Color(0xFF10261A)
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                colors = CardDefaults.cardColors(containerColor = bgCol),
                border = BorderStroke(1.dp, borderCol)
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text(title, fontWeight = FontWeight.Bold, color = borderCol, fontSize = 13.sp)
                    if (statusDetail.isNotBlank()) {
                        Text(statusDetail, fontSize = 12.sp, color = Color(0xFFD0D7DE))
                    }
                }
            }
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (activeTab) {
                // ─────────────────────────────────────────────────────────────
                // TAB 0: SCHLÜSSEL-TRESOR & SICHERHEIT
                // ─────────────────────────────────────────────────────────────
                0 -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CardBg),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("1. Neues Post-Quanten-Schlüsselpaar", fontWeight = FontWeight.Bold)
                            Text(
                                "Erzeugt einheitliches .pub/.sec-Paar (ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519 + VKAGE-HTSS).",
                                fontSize = 12.sp,
                                color = Color(0xFF8B949E)
                            )
                            OutlinedTextField(
                                value = newIdName,
                                onValueChange = { newIdName = it },
                                label = { Text("Name im Tresor") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = newIdWithVkage, onCheckedChange = { newIdWithVkage = it })
                                Text("Zusätzlich .vkage-Pad (16 KiB, Strict-Shannon) anlegen", fontSize = 12.sp)
                            }
                            Button(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        runCatching {
                                            withContext(Dispatchers.Default) {
                                                val bundle = KageNative.createIdentity(newIdWithVkage, 16384, true, false)
                                                val base = newIdName.trim().ifBlank { "mobil" }
                                                vault.saveAtomic("$base.pub", bundle.pubBytes)
                                                vault.saveAtomic("$base.sec", bundle.secBytes)
                                                bundle.vkageBytes?.let { vault.saveAtomic("$base.vkage", it) }
                                                Pair(base, bundle.fingerprint)
                                            }
                                        }.onSuccess { (base, fp) ->
                                            refreshVault()
                                            encPub = "$base.pub"
                                            decSec = "$base.sec"
                                            sigSec = "$base.sec"
                                            sigPub = "$base.pub"
                                            if (newIdWithVkage) {
                                                encVkage = "$base.vkage"
                                                decVkage = "$base.vkage"
                                            }
                                            showOk("Schlüsselpaar erzeugt", "$base.pub / $base.sec · $fp")
                                        }.onFailure {
                                            showErr("Fehler", it.message ?: "Keygen fehlgeschlagen")
                                        }
                                        busy = false
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("✨ Schlüsselpaar im Tresor erzeugen")
                            }
                        }
                    }

                    Card(
                        colors = CardDefaults.cardColors(containerColor = CardBg),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("2. V-KAGE-v2-Hyperschlüssel (P=NP-Schutzschild)", fontWeight = FontWeight.Bold)
                            OutlinedTextField(
                                value = newVkName,
                                onValueChange = { newVkName = it },
                                label = { Text("Pad-Name (.vkage)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Text("Direktes Shannon-One-Time-Pad: $newVkPadBytes Byte", fontSize = 12.sp)
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = { newVkPadBytes = 16384 }) { Text("16K", fontSize = 11.sp) }
                                OutlinedButton(onClick = { newVkPadBytes = 65536 }) { Text("64K", fontSize = 11.sp) }
                                OutlinedButton(onClick = { newVkPadBytes = 1048576 }) { Text("1M", fontSize = 11.sp) }
                                OutlinedButton(onClick = { autoSizeVkageFileLauncher.launch(arrayOf("*/*")) }) {
                                    Text("📏 Datei…", fontSize = 11.sp)
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = newVkStrict, onCheckedChange = { newVkStrict = it })
                                Text("Strict-Shannon", fontSize = 12.sp)
                                Spacer(Modifier.width(12.dp))
                                Checkbox(checked = newVkBurn, onCheckedChange = { newVkBurn = it })
                                Text("Burn-on-Encrypt", fontSize = 12.sp)
                            }
                            Button(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        runCatching {
                                            withContext(Dispatchers.Default) {
                                                val (bytes, kid) = KageNative.createVkagePad(
                                                    newVkPadBytes,
                                                    newVkStrict,
                                                    newVkBurn
                                                )
                                                val fn = "${newVkName.trim().ifBlank { "shield" }}.vkage"
                                                vault.saveAtomic(fn, bytes)
                                                Pair(fn, kid)
                                            }
                                        }.onSuccess { (fn, kid) ->
                                            refreshVault()
                                            encVkage = fn
                                            decVkage = fn
                                            showOk("V-KAGE-Pad erzeugt", "$fn · $kid ($newVkPadBytes B)")
                                        }.onFailure {
                                            showErr("Fehler", it.message ?: "Pad-Erzeugung fehlgeschlagen")
                                        }
                                        busy = false
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("🌌 .vkage-Hyperschlüssel anlegen")
                            }
                        }
                    }

                    // Geräteschutz & Import
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CardBg),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("3. Tresor-Inhalt & Handy-Schutz", fontWeight = FontWeight.Bold)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Biometrie / PIN vor geheimen Schlüsseln", fontSize = 13.sp)
                                Switch(
                                    checked = biometricLock,
                                    onCheckedChange = {
                                        biometricLock = it
                                        vault.biometricLockEnabled = it
                                    }
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Screenshot-Schutz (FLAG_SECURE)", fontSize = 13.sp)
                                Switch(
                                    checked = screenshotShield,
                                    onCheckedChange = {
                                        screenshotShield = it
                                        onToggleScreenshotShield(it)
                                    }
                                )
                            }
                            OutlinedButton(
                                onClick = { importKeyLauncher.launch(arrayOf("*/*")) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("📥 Schlüsseldatei importieren (.pub / .sec / .vkage)")
                            }
                            HorizontalDivider(color = CardBorder)

                            if (entries.isEmpty()) {
                                Text("Noch keine Schlüssel im Tresor.", fontSize = 12.sp, color = Color(0xFF8B949E))
                            }
                            for (entry in entries) {
                                Card(
                                    colors = CardDefaults.cardColors(containerColor = ObsidianBg),
                                    border = BorderStroke(1.dp, CardBorder),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(entry.fileName, fontWeight = FontWeight.Bold, color = QuantumBlue)
                                        when (val inf = entry.inspection) {
                                            is KeyInspection.PublicInfo -> {
                                                Text(inf.fingerprint, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                                            }
                                            is KeyInspection.SecretInfo -> {
                                                Text("Geheimer Schlüssel · ${inf.fingerprint}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                                            }
                                            is KeyInspection.VkageInfo -> {
                                                val frac = if (inf.padCapacity > 0) {
                                                    inf.remainingPad.toFloat() / inf.padCapacity.toFloat()
                                                } else 0f
                                                Text(
                                                    "${inf.keyId} · Gen=${inf.generation} · ${inf.remainingPad}/${inf.padCapacity} B frei",
                                                    fontFamily = FontFamily.Monospace,
                                                    fontSize = 11.sp
                                                )
                                                LinearProgressIndicator(
                                                    progress = { frac },
                                                    modifier = Modifier.fillMaxWidth(),
                                                    color = EmeraldOk
                                                )
                                            }
                                        }
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            TextButton(onClick = {
                                                val exportAction = {
                                                    val raw = vault.readBytes(entry.fileName)
                                                    vault.shareBinaryViaSheet(entry.fileName, raw)
                                                }
                                                if (entry.extension == "pub") {
                                                    exportAction()
                                                } else {
                                                    vault.authenticateForSecretUse(
                                                        activity,
                                                        "Geheimen Schlüssel '${entry.fileName}' teilen/exportieren",
                                                        exportAction,
                                                        { showErr("Gesperrt", it) }
                                                    )
                                                }
                                            }) {
                                                Text("📤 Teilen")
                                            }
                                            TextButton(onClick = {
                                                val saveAction = {
                                                    pendingSaveBytes = vault.readBytes(entry.fileName)
                                                    saveDocumentLauncher.launch(entry.fileName)
                                                }
                                                if (entry.extension == "pub") {
                                                    saveAction()
                                                } else {
                                                    vault.authenticateForSecretUse(
                                                        activity,
                                                        "Geheimen Schlüssel '${entry.fileName}' speichern",
                                                        saveAction,
                                                        { showErr("Gesperrt", it) }
                                                    )
                                                }
                                            }) {
                                                Text("💾 Speichern")
                                            }
                                            TextButton(onClick = {
                                                vault.deleteEntry(entry.fileName)
                                                refreshVault()
                                                showOk("Gelöscht", "${entry.fileName} sicher überschrieben & entfernt.")
                                            }) {
                                                Text("🗑️ Löschen", color = CrimsonErr)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // ─────────────────────────────────────────────────────────────
                // TAB 1: VERSCHLÜSSELN
                // ─────────────────────────────────────────────────────────────
                1 -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CardBg),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = !encFileMode,
                                    onClick = { encFileMode = false },
                                    label = { Text("💬 Text (KAGE-ARMOR)") }
                                )
                                FilterChip(
                                    selected = encFileMode,
                                    onClick = { encFileMode = true },
                                    label = { Text("📁 Datei") }
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = encPureVkage, onCheckedChange = { encPureVkage = it })
                                Text("Reiner V-KAGE-Modus (ohne Public Key)", fontSize = 12.sp)
                            }
                            if (!encPureVkage) {
                                KeySelectorDropdown("Empfänger Public Key (.pub)", pubKeys, encPub, false) { encPub = it }
                                KeySelectorDropdown("Optional Sign-then-Encrypt (.sec)", secKeys, encSenderSec, true) { encSenderSec = it }
                            }
                            KeySelectorDropdown("Optionaler .vkage-Schutzschild (P=NP)", vkageKeys, encVkage, !encPureVkage) { encVkage = it }
                            if (encVkage.isNotBlank()) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(checked = encBurnPad, onCheckedChange = { encBurnPad = it })
                                    Text("Verbrauchtes Pad sofort nullen (Forward Secrecy)", fontSize = 12.sp)
                                }
                            }

                            val runEncrypt = {
                                busy = true
                                scope.launch {
                                    runCatching {
                                        val payload = if (encFileMode) {
                                            encLoadedFileBytes ?: error("Bitte zuerst eine Datei auswählen.")
                                        } else {
                                            encTextIn.toByteArray(Charsets.UTF_8)
                                        }
                                        withContext(Dispatchers.Default) {
                                            val pubB = if (!encPureVkage && encPub.isNotBlank()) vault.readBytes(encPub) else null
                                            val secB = if (!encPureVkage && encSenderSec.isNotBlank()) vault.readBytes(encSenderSec) else null
                                            val vkB = if (encVkage.isNotBlank()) vault.readBytes(encVkage) else null
                                            val res = KageNative.encrypt(
                                                recipientPub = pubB,
                                                senderSec = secB,
                                                vkageKey = vkB,
                                                burnUsedPad = encBurnPad,
                                                armor = !encFileMode,
                                                plaintext = payload
                                            )
                                            if (res.updatedVkageKey != null && encVkage.isNotBlank()) {
                                                vault.saveAtomic(encVkage, res.updatedVkageKey)
                                            }
                                            res
                                        }
                                    }.onSuccess { res ->
                                        refreshVault()
                                        showOk("Verschlüsselt", res.regimeSummary)
                                        if (encFileMode) {
                                            pendingSaveBytes = res.outputBytes
                                            val outName = "${encLoadedFileName.ifBlank { "geheim" }}.kage"
                                            saveDocumentLauncher.launch(outName)
                                        } else {
                                            encArmorOut = res.outputBytes.toString(Charsets.UTF_8)
                                        }
                                    }.onFailure {
                                        showErr("Verschlüsselung fehlgeschlagen", it.message ?: "Fehler")
                                    }
                                    busy = false
                                }
                            }

                            if (!encFileMode) {
                                OutlinedTextField(
                                    value = encTextIn,
                                    onValueChange = { encTextIn = it },
                                    label = { Text("Geheime Nachricht") },
                                    minLines = 4,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Button(
                                    enabled = !busy,
                                    onClick = {
                                        if (encSenderSec.isNotBlank() || encVkage.isNotBlank()) {
                                            vault.authenticateForSecretUse(
                                                activity,
                                                "Schlüssel zum Verschlüsseln freigeben",
                                                { runEncrypt() },
                                                { showErr("Gesperrt", it) }
                                            )
                                        } else {
                                            runEncrypt()
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("🔒 Jetzt verschlüsseln")
                                }
                                if (encArmorOut.isNotBlank()) {
                                    OutlinedTextField(
                                        value = encArmorOut,
                                        onValueChange = {},
                                        readOnly = true,
                                        label = { Text("KAGE-ARMOR Chiffretext") },
                                        maxLines = 6,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = {
                                                copyToClipboard(activity, "KAGE Ciphertext", encArmorOut)
                                                showOk("Kopiert", "KAGE-ARMOR in die Zwischenablage kopiert.")
                                            },
                                            modifier = Modifier.weight(1f)
                                        ) { Text("📋 Kopieren") }
                                        OutlinedButton(
                                            onClick = { vault.shareTextViaSheet("Verschlüsselte KAGE-Nachricht", encArmorOut) },
                                            modifier = Modifier.weight(1f)
                                        ) { Text("📤 Teilen…") }
                                    }
                                }
                            } else {
                                OutlinedButton(
                                    onClick = { pickEncFileLauncher.launch(arrayOf("*/*")) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        if (encLoadedFileBytes == null) "📂 Zu verschlüsselnde Datei wählen…"
                                        else "📄 $encLoadedFileName (${encLoadedFileBytes?.size ?: 0} Byte)"
                                    )
                                }
                                Button(
                                    enabled = !busy && encLoadedFileBytes != null,
                                    onClick = {
                                        if (encSenderSec.isNotBlank() || encVkage.isNotBlank()) {
                                            vault.authenticateForSecretUse(
                                                activity,
                                                "Schlüssel zum Verschlüsseln freigeben",
                                                { runEncrypt() },
                                                { showErr("Gesperrt", it) }
                                            )
                                        } else {
                                            runEncrypt()
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("🔒 Datei verschlüsseln & speichern")
                                }
                            }
                        }
                    }
                }

                // ─────────────────────────────────────────────────────────────
                // TAB 2: ENTSCHLÜSSELN
                // ─────────────────────────────────────────────────────────────
                2 -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CardBg),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = !decFileMode,
                                    onClick = { decFileMode = false },
                                    label = { Text("💬 KAGE-ARMOR Text") }
                                )
                                FilterChip(
                                    selected = decFileMode,
                                    onClick = { decFileMode = true },
                                    label = { Text("📁 Datei") }
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = decPureVkage, onCheckedChange = { decPureVkage = it })
                                Text("Reiner V-KAGE-Modus (ohne Secret Key .sec)", fontSize = 12.sp)
                            }
                            if (!decPureVkage) {
                                KeySelectorDropdown("Eigener Secret Key (.sec)", secKeys, decSec, false) { decSec = it }
                                KeySelectorDropdown("Optional Absender prüfen (.pub)", pubKeys, decSenderPub, true) { decSenderPub = it }
                            }
                            KeySelectorDropdown("Optionaler .vkage-Schlüssel", vkageKeys, decVkage, !decPureVkage) { decVkage = it }

                            val runDecrypt = {
                                busy = true
                                decSigBadge = null
                                scope.launch {
                                    runCatching {
                                        val inputBytes = if (decFileMode) {
                                            decLoadedFileBytes ?: error("Bitte verschlüsselte Datei auswählen.")
                                        } else {
                                            decArmorIn.toByteArray(Charsets.UTF_8)
                                        }
                                        withContext(Dispatchers.Default) {
                                            val secB = if (!decPureVkage && decSec.isNotBlank()) vault.readBytes(decSec) else null
                                            val sPubB = if (!decPureVkage && decSenderPub.isNotBlank()) vault.readBytes(decSenderPub) else null
                                            val vkB = if (decVkage.isNotBlank()) vault.readBytes(decVkage) else null
                                            KageNative.decrypt(secB, sPubB, vkB, inputBytes)
                                        }
                                    }.onSuccess { res ->
                                        if (res.verifiedSignerFingerprint != null) {
                                            decSigBadge = "Signiert von ${res.verifiedSignerFingerprint}\n${res.signatureBadge ?: ""}"
                                        }
                                        showOk("Entschlüsselt", "${res.plaintext.size} Byte erfolgreich wiederhergestellt.")
                                        if (decFileMode) {
                                            pendingSaveBytes = res.plaintext
                                            val outName = decLoadedFileName.removeSuffix(".kage").removeSuffix(".vk") + ".offen"
                                            saveDocumentLauncher.launch(outName)
                                        } else {
                                            decTextOut = res.plaintext.toString(Charsets.UTF_8)
                                        }
                                    }.onFailure {
                                        showErr("Entschlüsselung fehlgeschlagen", it.message ?: "Fehler")
                                    }
                                    busy = false
                                }
                            }

                            if (!decFileMode) {
                                OutlinedTextField(
                                    value = decArmorIn,
                                    onValueChange = { decArmorIn = it },
                                    label = { Text("-----BEGIN KAGE CIPHERTEXT-----") },
                                    minLines = 4,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Button(
                                    enabled = !busy,
                                    onClick = {
                                        vault.authenticateForSecretUse(
                                            activity,
                                            "Geheimen Schlüssel zum Entschlüsseln freigeben",
                                            { runDecrypt() },
                                            { showErr("Gesperrt", it) }
                                        )
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("🔓 Jetzt entschlüsseln")
                                }
                                decSigBadge?.let { badge ->
                                    Card(
                                        colors = CardDefaults.cardColors(containerColor = Color(0xFF102A1B)),
                                        border = BorderStroke(1.dp, EmeraldOk)
                                    ) {
                                        Text(badge, modifier = Modifier.padding(10.dp), color = EmeraldOk, fontSize = 12.sp)
                                    }
                                }
                                if (decTextOut.isNotBlank()) {
                                    OutlinedTextField(
                                        value = decTextOut,
                                        onValueChange = {},
                                        readOnly = true,
                                        label = { Text("Entschlüsselter Klartext") },
                                        minLines = 3,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = { copyToClipboard(activity, "Klartext", decTextOut) },
                                            modifier = Modifier.weight(1f)
                                        ) { Text("📋 Kopieren") }
                                        OutlinedButton(
                                            onClick = { decTextOut = "" },
                                            modifier = Modifier.weight(1f)
                                        ) { Text("🧹 Leeren") }
                                    }
                                }
                            } else {
                                OutlinedButton(
                                    onClick = { pickDecFileLauncher.launch(arrayOf("*/*")) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        if (decLoadedFileBytes == null) "📂 Verschlüsselte Datei wählen…"
                                        else "📄 $decLoadedFileName (${decLoadedFileBytes?.size ?: 0} Byte)"
                                    )
                                }
                                Button(
                                    enabled = !busy && decLoadedFileBytes != null,
                                    onClick = {
                                        vault.authenticateForSecretUse(
                                            activity,
                                            "Geheimen Schlüssel zum Entschlüsseln freigeben",
                                            { runDecrypt() },
                                            { showErr("Gesperrt", it) }
                                        )
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("🔓 Datei entschlüsseln & speichern")
                                }
                            }
                        }
                    }
                }

                // ─────────────────────────────────────────────────────────────
                // TAB 3: 3-SCHICHTEN-SIGNATUR (SIGNIEREN & PRÜFEN)
                // ─────────────────────────────────────────────────────────────
                else -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CardBg),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = !sigIsVerify,
                                    onClick = { sigIsVerify = false; sigVerifiedBadge = null },
                                    label = { Text("✍️ Signieren") }
                                )
                                FilterChip(
                                    selected = sigIsVerify,
                                    onClick = { sigIsVerify = true; sigVerifiedBadge = null },
                                    label = { Text("✅ Prüfen") }
                                )
                                FilterChip(
                                    selected = sigFileMode,
                                    onClick = { sigFileMode = !sigFileMode },
                                    label = { Text(if (sigFileMode) "📁 Datei" else "💬 Text") }
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = sigAttached, onCheckedChange = { sigAttached = it })
                                Text("Eingebettetes All-in-One-Paket (--attached)", fontSize = 12.sp)
                            }

                            if (!sigIsVerify) {
                                KeySelectorDropdown("Eigener Secret Key (.sec)", secKeys, sigSec, false) { sigSec = it }
                                KeySelectorDropdown("Optional 4. Schicht (.vkage)", vkageKeys, sigVkage, true) { sigVkage = it }

                                if (!sigFileMode) {
                                    OutlinedTextField(
                                        value = sigTextIn,
                                        onValueChange = { sigTextIn = it },
                                        label = { Text("Zu signierender Text") },
                                        minLines = 3,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                } else {
                                    OutlinedButton(
                                        onClick = { pickSigFileLauncher.launch(arrayOf("*/*")) },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            if (sigFileBytes == null) "📂 Zu signierende Datei wählen…"
                                            else "📄 $sigFileName (${sigFileBytes?.size ?: 0} Byte)"
                                        )
                                    }
                                }

                                Button(
                                    enabled = !busy,
                                    onClick = {
                                        vault.authenticateForSecretUse(
                                            activity,
                                            "3-Schichten-Quantensignatur erstellen",
                                            {
                                                busy = true
                                                scope.launch {
                                                    runCatching {
                                                        val msg = if (sigFileMode) {
                                                            sigFileBytes ?: error("Bitte Datei wählen.")
                                                        } else {
                                                            sigTextIn.toByteArray(Charsets.UTF_8)
                                                        }
                                                        withContext(Dispatchers.Default) {
                                                            val secB = vault.readBytes(sigSec)
                                                            val vkB = if (sigVkage.isNotBlank()) vault.readBytes(sigVkage) else null
                                                            val res = KageNative.sign(secB, vkB, sigAttached, !sigFileMode, msg)
                                                            if (res.updatedVkageKey != null && sigVkage.isNotBlank()) {
                                                                vault.saveAtomic(sigVkage, res.updatedVkageKey)
                                                            }
                                                            res
                                                        }
                                                    }.onSuccess { res ->
                                                        refreshVault()
                                                        showOk("3-fach signiert", "Unterzeichner: ${res.signerFingerprint}")
                                                        if (sigFileMode) {
                                                            pendingSaveBytes = res.signatureOrPackage
                                                            val ext = if (sigAttached) "ksig" else "sig"
                                                            saveDocumentLauncher.launch("${sigFileName.ifBlank { "dok" }}.$ext")
                                                        } else {
                                                            sigArmorBlock = res.signatureOrPackage.toString(Charsets.UTF_8)
                                                        }
                                                    }.onFailure {
                                                        showErr("Signieren fehlgeschlagen", it.message ?: "Fehler")
                                                    }
                                                    busy = false
                                                }
                                            },
                                            { showErr("Gesperrt", it) }
                                        )
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("✍️ Mit Ed25519 + ML-DSA-65 + VKAGE-HTSS signieren")
                                }

                                if (!sigFileMode && sigArmorBlock.isNotBlank()) {
                                    OutlinedTextField(
                                        value = sigArmorBlock,
                                        onValueChange = {},
                                        readOnly = true,
                                        maxLines = 5,
                                        label = { Text("KAGE-ARMOR Signatur") },
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = { copyToClipboard(activity, "KAGE Signature", sigArmorBlock) },
                                            modifier = Modifier.weight(1f)
                                        ) { Text("📋 Kopieren") }
                                        OutlinedButton(
                                            onClick = { vault.shareTextViaSheet("KAGE Quantensignatur", sigArmorBlock) },
                                            modifier = Modifier.weight(1f)
                                        ) { Text("📤 Teilen…") }
                                    }
                                }
                            } else {
                                KeySelectorDropdown("Unterzeichner Public Key (.pub)", pubKeys, sigPub, false) { sigPub = it }
                                KeySelectorDropdown("Optional 4. Schicht (.vkage)", vkageKeys, sigVkage, true) { sigVkage = it }

                                if (!sigFileMode) {
                                    if (!sigAttached) {
                                        OutlinedTextField(
                                            value = sigTextIn,
                                            onValueChange = { sigTextIn = it },
                                            label = { Text("Originaltext") },
                                            minLines = 2,
                                            modifier = Modifier.fillMaxWidth()
                                        )
                                    }
                                    OutlinedTextField(
                                        value = sigArmorBlock,
                                        onValueChange = { sigArmorBlock = it },
                                        label = { Text("KAGE-ARMOR Signatur / Paket") },
                                        minLines = 4,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                } else {
                                    OutlinedButton(
                                        onClick = { pickSigFileLauncher.launch(arrayOf("*/*")) },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            if (sigFileBytes == null) {
                                                if (sigAttached) "📂 .ksig-Paket wählen…" else "📂 Originaldatei wählen…"
                                            } else "📄 $sigFileName (${sigFileBytes?.size ?: 0} B)"
                                        )
                                    }
                                    if (!sigAttached) {
                                        OutlinedButton(
                                            onClick = { pickDetachedSigLauncher.launch(arrayOf("*/*")) },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                if (sigDetachedBytes == null) "📂 Separate .sig-Datei wählen…"
                                                else "✍️ $sigDetachedName (${sigDetachedBytes?.size ?: 0} B)"
                                            )
                                        }
                                    }
                                }

                                Button(
                                    enabled = !busy,
                                    onClick = {
                                        busy = true
                                        sigVerifiedBadge = null
                                        scope.launch {
                                            runCatching {
                                                val msgOrPkg = if (sigFileMode) {
                                                    sigFileBytes ?: error("Bitte Datei wählen.")
                                                } else if (sigAttached) {
                                                    sigArmorBlock.toByteArray(Charsets.UTF_8)
                                                } else {
                                                    sigTextIn.toByteArray(Charsets.UTF_8)
                                                }
                                                val det = if (sigAttached) null else if (sigFileMode) {
                                                    sigDetachedBytes ?: error("Bitte .sig-Datei wählen.")
                                                } else {
                                                    sigArmorBlock.toByteArray(Charsets.UTF_8)
                                                }
                                                withContext(Dispatchers.Default) {
                                                    val pubB = vault.readBytes(sigPub)
                                                    val vkB = if (sigVkage.isNotBlank()) vault.readBytes(sigVkage) else null
                                                    KageNative.verify(pubB, vkB, sigAttached, msgOrPkg, det)
                                                }
                                            }.onSuccess { res ->
                                                sigVerifiedBadge = "✅ GÜLTIG — ${res.signerFingerprint}\n${res.layersBadge}"
                                                showOk("Signatur verifiziert", res.layersBadge)
                                                if (sigAttached && res.extractedMessage != null) {
                                                    if (sigFileMode) {
                                                        pendingSaveBytes = res.extractedMessage
                                                        saveDocumentLauncher.launch("verifiziert.bin")
                                                    } else {
                                                        sigTextIn = res.extractedMessage.toString(Charsets.UTF_8)
                                                    }
                                                }
                                            }.onFailure {
                                                showErr("Signatur UNGÜLTIG", it.message ?: "Prüfung fehlgeschlagen")
                                            }
                                            busy = false
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("✅ Alle Signaturschichten prüfen")
                                }

                                sigVerifiedBadge?.let { badge ->
                                    Card(
                                        colors = CardDefaults.cardColors(containerColor = Color(0xFF102A1B)),
                                        border = BorderStroke(1.dp, EmeraldOk),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(badge, modifier = Modifier.padding(12.dp), color = EmeraldOk, fontSize = 13.sp)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
