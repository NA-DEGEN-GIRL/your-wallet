# spec/15 §3.2: JNI_OnLoad finds dev.yw.app.Native by name and registers its five native methods by name, so R8 keeps
# the class and those method names (AGP's default rules keep native method names; this states it for our class).
-keep class dev.yw.app.Native {
    native <methods>;
}

# 2026-12-05 A4-2 (spec/15 §4.2, §18 47·54·99 (5)): androidx.annotation:annotation-jvm 1.8.1's consumer rules
# (META-INF/proguard/androidx-annotations.pro), which build.gradle ignores, word for word but for their first line
# `-keep,allowobfuscation @interface androidx.annotation.Keep`. Classes and members marked @Keep stay kept; the Keep
# annotation class itself is no longer kept, so R8 drops it and with it the Kotlin annotations on it, the only Kotlin
# names the release dex held (check-android-deps.mjs dex: none may be left).
-keep @androidx.annotation.Keep class * {*;}

-keepclasseswithmembers class * {
    @androidx.annotation.Keep <methods>;
}

-keepclasseswithmembers class * {
    @androidx.annotation.Keep <fields>;
}

-keepclasseswithmembers class * {
    @androidx.annotation.Keep <init>(...);
}

-keepclassmembers,allowobfuscation class * {
  @androidx.annotation.DoNotInline <methods>;
}
