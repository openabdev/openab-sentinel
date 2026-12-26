# Sentinel Gate Android shell rules
-keepattributes *Annotation*
-keepclassmembers class com.ttmuse.sentinel.bridge.SentinelBridge$JsInterface {
    @android.webkit.JavascriptInterface <methods>;
}
