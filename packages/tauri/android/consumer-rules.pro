# Credential Manager loads its Play services provider by reflection.
-if class androidx.credentials.CredentialManager
-keep class androidx.credentials.playservices.** { *; }

# Tauri creates the plugin by name and calls its commands by reflection.
-keep class com.jw1980.passkey.tauri.PasskeyPlugin { *; }
-keep class com.jw1980.passkey.tauri.CredentialArgs { *; }
-keep class com.jw1980.passkey.tauri.OpenUrlArgs { *; }
