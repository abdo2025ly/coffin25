
📦 ABDO Subdomain Scanner - Telegram Bot Edition

==============================
📲 شرح التثبيت على Termux
==============================

1. تحميل الأداة:
----------------
- إذا كان لديك الرابط المباشر:
  wget https://your-upload-link.com/abdo_tool.zip
  unzip abdo_tool.zip
  cd abdo_tool

- أو إذا نقلت الملف يدويًا:
  cd /sdcard/Download
  mv abdo_tool.zip $HOME
  cd $HOME
  unzip abdo_tool.zip

2. تثبيت بايثون:
----------------
pkg update && pkg install python -y

3. تثبيت الحزم المطلوبة:
------------------------
pip install requests rich

4. إعطاء صلاحيات تنفيذ للملف:
-----------------------------
chmod +x abdo_scan.py

5. تشغيل الأداة:
----------------
python abdo_scan.py


==============================
⚙️ الإعدادات المطلوبة
==============================

🔸 Bot Token:
  - احصل عليه من @BotFather بعد إنشاء البوت.

🔸 Chat ID:
  - أرسل رسالة إلى البوت ثم افتح:
    https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates
  - ستجد "chat":{"id":....} استخدم هذا الرقم.

==============================
🎉 عند التشغيل:
==============================

- اختر "Start Scan".
- أدخل التوكن ومعرّف الشات.
- أدخل الدومين الذي تريد فحصه.
- سيتم إرسال النتائج إلى تيليجرام.

==============================
☠️ ABDO TOOL by The Coffin ☠️
==============================
