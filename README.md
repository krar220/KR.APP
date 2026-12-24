# متجر ود حميدة لقطع غيار السيارات

مشروع متكامل يحتوي على:
- **`www/index.html`**: متجر العملاء (RTL، صور المنتجات، الأسعار، تحويل العملة `ج.س / USD`، البحث والتصفية، وسلة المشتريات).
- **`www/admin.html`**: لوحة التحكم (نظرة عامة، رسم بياني للمبيعات، إدارة الطلبات، إدارة المنتجات والمخزون، وإعدادات المتجر).
- **`www/manifest.json`** و **`www/sw.js`** و **`icon-192.png` / `icon-512.png`**: إعدادات تطبيق الويب التقدمي (**PWA**).
- **`capacitor.config.json`** و **`package.json`**: إعدادات تحويل المشروع إلى تطبيق **Android APK** عبر Capacitor.

---

## 1) النشر على GitHub Pages (للحصول على رابط مباشر)
1. من إعدادات المستودع على GitHub افتح **Settings** ← **Pages**.
2. اختر فرع `main` ومجلد `/www` ثم احفظ.
3. سيظهر لك رابط المتجر المباشر، ولوحة التحكم على الرابط `/admin.html`.

---

## 2) تحويل المشروع إلى تطبيق APK

### الطريقة السهلة عبر PWABuilder
1. انسخ رابط GitHub Pages للمتجر.
2. افتح [PWABuilder](https://www.pwabuilder.com/) والصق الرابط.
3. اختر **Package for Stores** ← **Android** ثم نزّل ملف **APK / AAB**.

### الطريقة الاحترافية عبر Capacitor
```bash
npm install
npx cap add android
npx cap sync android
npx cap open android
```
ثم من داخل **Android Studio**:  
`Build` ← `Build Bundle(s) / APK(s)` ← `Build APK(s)`.
