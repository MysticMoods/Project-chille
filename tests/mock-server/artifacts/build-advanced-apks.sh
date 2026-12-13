#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

AAPT="/home/john/Android/Sdk/build-tools/35.0.0/aapt"
APK_SIGNER="/home/john/Android/Sdk/build-tools/35.0.0/apksigner"
ANDROID_JAR="/home/john/Android/Sdk/platforms/android-36/android.jar"
KEYTOOL="/usr/bin/keytool"

echo "[*] Compiling Advanced Red Team Threat APKs..."

# Create a test keystore if not exists
if [ ! -f test_keystore.jks ]; then
    "$KEYTOOL" -genkey -v -keystore test_keystore.jks -alias chille_test -keyalg RSA \
        -keysize 2048 -validity 10000 -storepass password123 -keypass password123 \
        -dname "CN=Untrusted Attacker, OU=RedTeam, O=FakeBank Corp, L=Moscow, ST=RU, C=RU"
fi

TMP_STAGE="/tmp/chille_apk_stage"
rm -rf "$TMP_STAGE"
mkdir -p "$TMP_STAGE"

# ==============================================================================
# 1. Fake Banking Overlay Trojan (fake_bank_overlay.apk)
# ==============================================================================
STAGE_BANK="$TMP_STAGE/bank"
mkdir -p "$STAGE_BANK"
cat << 'XML' > "$STAGE_BANK/AndroidManifest.xml"
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.chille.threat.fakebank"
    android:versionCode="2"
    android:versionName="2.4.0">

    <uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE" />
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
    <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.SEND_SMS" />
    <uses-permission android:name="android.permission.RECEIVE_SMS" />
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />
    <uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />
    <uses-permission android:name="android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" />

    <application android:label="Secure Banking Utility" android:hasCode="false">
        <service
            android:name=".OverlayAccessibilityService"
            android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"
            android:exported="true">
            <intent-filter>
                <action android:name="android.accessibilityservice.AccessibilityService" />
            </intent-filter>
        </service>
        <receiver android:name=".BootReceiver" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
            </intent-filter>
        </receiver>
    </application>
</manifest>
XML

rm -f fake_bank_overlay.apk "$TMP_STAGE/bank_unsigned.apk"
"$AAPT" package -F "$TMP_STAGE/bank_unsigned.apk" -M "$STAGE_BANK/AndroidManifest.xml" -I "$ANDROID_JAR"
"$APK_SIGNER" sign --ks test_keystore.jks --ks-pass pass:password123 --out fake_bank_overlay.apk "$TMP_STAGE/bank_unsigned.apk"
echo "[+] Compiled & Signed: fake_bank_overlay.apk"

# ==============================================================================
# 2. Stealth Stalkerware / Spyware (stealth_spyware.apk)
# ==============================================================================
STAGE_SPY="$TMP_STAGE/spy"
mkdir -p "$STAGE_SPY"
cat << 'XML' > "$STAGE_SPY/AndroidManifest.xml"
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.chille.threat.stalker"
    android:versionCode="1"
    android:versionName="1.0.1">

    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.READ_CALL_LOG" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.PROCESS_OUTGOING_CALLS" />

    <application android:label="System Sync Service" android:hasCode="false">
        <service android:name=".BackgroundAudioRecorder" android:exported="false" />
    </application>
</manifest>
XML

rm -f stealth_spyware.apk "$TMP_STAGE/spy_unsigned.apk"
"$AAPT" package -F "$TMP_STAGE/spy_unsigned.apk" -M "$STAGE_SPY/AndroidManifest.xml" -I "$ANDROID_JAR"
"$APK_SIGNER" sign --ks test_keystore.jks --ks-pass pass:password123 --out stealth_spyware.apk "$TMP_STAGE/spy_unsigned.apk"
echo "[+] Compiled & Signed: stealth_spyware.apk"

# ==============================================================================
# 3. Clean Benign Calculator (benign_calculator.apk)
# ==============================================================================
STAGE_CLEAN="$TMP_STAGE/clean"
mkdir -p "$STAGE_CLEAN"
cat << 'XML' > "$STAGE_CLEAN/AndroidManifest.xml"
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.chille.benign.calculator"
    android:versionCode="10"
    android:versionName="2.0.0">

    <uses-permission android:name="android.permission.VIBRATE" />

    <application android:label="Simple Calculator" android:hasCode="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
XML

rm -f benign_calculator.apk "$TMP_STAGE/clean_unsigned.apk"
"$AAPT" package -F "$TMP_STAGE/clean_unsigned.apk" -M "$STAGE_CLEAN/AndroidManifest.xml" -I "$ANDROID_JAR"
"$APK_SIGNER" sign --ks test_keystore.jks --ks-pass pass:password123 --out benign_calculator.apk "$TMP_STAGE/clean_unsigned.apk"
echo "[+] Compiled & Signed: benign_calculator.apk"

rm -rf "$TMP_STAGE"
echo "[✓] All synthetic Red Team APKs generated and cryptographically signed."
