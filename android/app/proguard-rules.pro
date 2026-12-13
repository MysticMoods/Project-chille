# Project Chille - ProGuard / R8 Hardening Rules

# Keep Jetpack Compose & AndroidX components
-keep class androidx.compose.** { *; }
-keep class androidx.activity.compose.** { *; }
-dontwarn androidx.compose.**

# Keep OkHttp & Gson models
-keepattributes Signature
-keepattributes *Annotation*
-keep class com.project.chille.network.** { *; }
-keep class com.project.chille.network.Models$** { *; }
-keepclassmembers class * {
    @com.google.gson.annotations.SerializedName <fields>;
}
-dontwarn okhttp3.**
-dontwarn okio.**

# Keep Room DB entities & DAOs
-keep class androidx.room.** { *; }
-keep class com.project.chille.db.** { *; }

# Keep Project Chille Services & Activities declared in AndroidManifest
-keep class com.project.chille.ui.** { *; }
-keep class com.project.chille.gatekeeper.** { *; }
-keep class com.project.chille.scout.** { *; }
-keep class com.project.chille.ChilleApplication { *; }

# Strip line numbers and debug metadata for security
-renamesourcefileattribute SourceFile
-keepattributes SourceFile,LineNumberTable
-repackageclasses 'com.project.chille.internal'

# Aggressive optimizations
-optimizations !code/simplification/arithmetic,!code/allocation/variable
-optimizationpasses 5
-allowaccessmodification
