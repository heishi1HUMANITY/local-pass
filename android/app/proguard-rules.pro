# JNA & UniFFI (localpass-core-ffi) R8/ProGuard keep rules
-keep class com.sun.jna.** { *; }
-dontwarn com.sun.jna.**
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
    public <methods>;
}
-keep class * implements com.sun.jna.** { *; }

-keep class uniffi.localpass_core_ffi.** { *; }
-keepclassmembers class uniffi.localpass_core_ffi.** { *; }
