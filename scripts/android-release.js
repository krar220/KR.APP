const fs=require('fs');
fs.appendFileSync('android/app/build.gradle',`
android {
  defaultConfig { versionCode ${100+Number(process.env.GITHUB_RUN_NUMBER||1)}; versionName "5.1.0" }
  signingConfigs { release {
    storeFile file("release.p12"); storeType "pkcs12"
    storePassword System.getenv("KEYSTORE_PASSWORD"); keyPassword System.getenv("KEYSTORE_PASSWORD")
    keyAlias "wadhameeda" } }
  buildTypes { release {
    signingConfig signingConfigs.release; minifyEnabled true; shrinkResources true
    proguardFiles getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro" } }
  packaging { resources { excludes += ["DebugProbesKt.bin"] } }
}
`);
fs.appendFileSync('android/app/proguard-rules.pro','\n-keep class com.getcapacitor.** { *; }\n');
