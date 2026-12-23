# Keep JNA and UniFFI generated bindings intact in Release R8 builds.
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,LineNumberTable,SourceFile
-renamesourcefileattribute SourceFile
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keepclassmembers class * extends com.sun.jna.Structure { public <fields>; }
-keep class com.antelopee.foliokey.ffi.** { *; }

-dontwarn java.awt.**
-dontwarn javax.swing.**

# CameraX reflective providers
-keep class androidx.camera.camera2.Camera2Config$DefaultProvider { *; }
-keep class * implements androidx.camera.core.CameraXConfig$Provider { *; }
-keepclassmembers class androidx.camera.camera2.Camera2Config$DefaultProvider { *; }

# ZXing enum hints & formats
-keep enum com.google.zxing.DecodeHintType { *; }
-keep enum com.google.zxing.BarcodeFormat { *; }
-keepclassmembers enum com.google.zxing.DecodeHintType {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
-keepclassmembers enum com.google.zxing.BarcodeFormat {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
