# ABDO Subdomain Scanner v2.0

أداة احترافية لاستكشاف النطاقات الفرعية (Subdomains) وفحص استجابتها عبر `HTTPS` / `HTTP` مع إمكانية حفظ التقارير بعدة صيغ وإرسالها اختيارياً عبر بوت تيليجرام. تعمل بكفاءة على **Termux** و **Linux** و **macOS**.

> **تنبيه قانوني وأخلاقي:** استخدم هذه الأداة فقط لفحص النطاقات التي تملكها أو لديك تصريح صريح باختبارها.

---

## أبرز المميزات (ما الجديد في v2.0)

- **استكشاف متعدد المصادر** بدلاً من الاعتماد على مصدر واحد فقط:
  - `crt.sh` (Certificate Transparency)
  - `HackerTarget` (Hostsearch API)
  - `AlienVault OTX` (Passive DNS)
  - `Anubis` (jldc.me)
  - مع إعادة المحاولة تلقائياً (Retry) وتجاوز أي مصدر متوقف دون تعطيل الفحص.
- **تصفية دقيقة للنطاقات**: إزالة التكرار و`*.` (Wildcards) والتحقق من صحة النطاق ومطابقته بشكل صارم لمنع النتائج الخاطئة.
- **فحص متوازي سريع واحترافي**:
  - تحليل DNS اختياري لجلب عنوان الـ `IP` واستبعاد النطاقات الميتة بسرعة.
  - فحص `HTTPS` ثم `HTTP` مع إعادة استخدام الاتصالات (`requests.Session` pool).
  - استخراج **رمز الحالة (Status Code)** و**عنوان الصفحة (`<title>`)** و**اسم السيرفر (`Server`)** و**زمن الاستجابة (ms)** و**رابط إعادة التوجيه**.
  - فلترة مخصصة لرموز الحالة مثل `200,301,302,403`.
- **واجهة طرفية احترافية (Rich UI)**:
  - شريط تقدم حي، تلوين حسب رمز الحالة، جدول نتائج منظم، وملخص إحصائي شامل.
  - حفظ تلقائي للنتائج الجزئية عند الضغط على `Ctrl+C`.
- **وضعان للتشغيل**:
  - **وضع القائمة التفاعلية** (مثل النسخة الأصلية وأكثر تطوراً).
  - **وضع سطر الأوامر (CLI)** للأتمتة والسكربتات.
- **تصدير تقارير متعددة الصيغ** داخل مجلد منظم بالوقت (`results/<domain>_<timestamp>/`):
  - `subdomains.txt` (جميع النطاقات المكتشفة)
  - `live_hosts.txt` (النطاقات الشغالة فقط)
  - `report.csv` (مناسب لـ Excel / Google Sheets)
  - `report.json` (تقرير منظم كامل)
- **تكامل تيليجرام اختياري وآمن**:
  - الأداة تعمل **محلياً بالكامل** دون الحاجة لإعداد بوت تيليجرام.
  - إخفاء التوكن أثناء الكتابة، ودعم متغيرات البيئة `ABDO_BOT_TOKEN` و `ABDO_CHAT_ID`، وحفظ الإعدادات محلياً بصلاحيات مقيدة (`0600`) خارج المستودع.
  - إرسال ملخص منسق + إرفاق ملفات التقارير.
- **دعم ذكي لـ Termux**: تشغيل الاهتزاز (`termux-vibrate`) فقط عند توفر الأمر دون إظهار أخطاء على الأنظمة الأخرى.

---

## التثبيت

### على Termux (Android)
```bash
pkg update && pkg install python git -y
git clone https://github.com/abdo2025ly/coffin25.git
cd coffin25
pip install -r requirements.txt
chmod +x abdo_scan.py
```

### على Linux / macOS
```bash
git clone https://github.com/abdo2025ly/coffin25.git
cd coffin25
pip install -r requirements.txt
chmod +x abdo_scan.py
```

---

## طريقة الاستخدام

### 1. الوضع التفاعلي (القائمة الرئيسية)
```bash
python3 abdo_scan.py
```

### 2. وضع سطر الأوامر (CLI)
```bash
# فحص سريع وحفظ التقارير محلياً
python3 abdo_scan.py -d example.com

# تحديد عدد الخيوط ورموز الحالة وصيغ التصدير
python3 abdo_scan.py -d example.com -t 40 --status 200,301,403 --formats txt,json,csv

# اختيار مصادر محددة فقط
python3 abdo_scan.py -d example.com --sources crtsh,hackertarget

# فحص HTTPS فقط وتخطي الشعار
python3 abdo_scan.py -d example.com --https-only --no-banner

# إرسال النتائج تلقائياً إلى تيليجرام عبر متغيرات البيئة (الطريقة الآمنة)
export ABDO_BOT_TOKEN="YOUR_BOT_TOKEN"
export ABDO_CHAT_ID="YOUR_CHAT_ID"
python3 abdo_scan.py -d example.com --telegram
```

### عرض جميع الخيارات
```bash
python3 abdo_scan.py --help
```

---

## إعداد بوت تيليجرام

1. أنشئ بوتاً عبر `@BotFather` واحصل على **Bot Token**.
2. أرسل رسالة للبوت ثم افتح الرابط التالي لمعرفة **Chat ID**:
   `https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates`
3. اختر **Configure Telegram Bot** من القائمة الرئيسية أو استخدم متغيرات البيئة `ABDO_BOT_TOKEN` و `ABDO_CHAT_ID`.

---

## بنية المشروع

```text
coffin25/
├── abdo_scan.py               # نقطة التشغيل الرئيسية
├── abdo_scanner/
│   ├── __init__.py            # معلومات الإصدار
│   ├── models.py              # نماذج البيانات (Dataclasses)
│   ├── utils.py               # التحقق من النطاقات واستخراج العناوين
│   ├── config.py              # إدارة إعدادات تيليجرام بشكل آمن
│   ├── discovery.py           # الاستكشاف متعدد المصادر
│   ├── scanner.py             # فحص DNS و HTTP/HTTPS المتوازي
│   ├── exporter.py            # تصدير TXT / CSV / JSON
│   ├── telegram_client.py     # عميل Telegram Bot API
│   ├── ui.py                  # واجهة Rich الطرفية
│   └── cli.py                 # سطر الأوامر والقائمة التفاعلية
├── tests/
│   └── test_abdo_scanner.py   # اختبارات الوحدة
├── .github/workflows/ci.yml   # اختبارات تلقائية عبر GitHub Actions
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## تشغيل الاختبارات

```bash
python3 -m unittest discover -s tests -v
```

---

☠️ **ABDO TOOL by The Coffin** ☠️
