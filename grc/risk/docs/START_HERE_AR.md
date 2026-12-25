# دليل مشروع Member 5 (M10 وM11 وM12)

آخر تحديث: 2026-12-25. نسخة من الدليل اللي على جهاز Member 5. `project_documents` و`references` مش في الـ repository.

## كل حاجة فين

| المكان | فيه إيه | تعدّل فيه؟ |
|---|---|---|
| `project_documents` | ملفاتك الأصلية: الـ SRS والتعليمات والـ rubric | لا |
| `references` | المصادر اللي نقلنا منها جداول الطرق الستة | لا |
| `M10_GUIDE.md` | شرح M10 بالعربي وخطوات تجربته | لا |
| `M12_GUIDE.md` | شرح M12 بالعربي وخطوات تجربته | لا |
| `integrated-cybersecurity-platform` | مشروع الفريق كله (نسخة من GitHub) | لا، ما عدا السطر الجاي |
| `integrated-cybersecurity-platform\grc\risk` | **شغلك إنت** | أيوه |

## جوه `grc\risk`

| الفولدر | فيه إيه |
|---|---|
| `app\web` | الشاشات |
| `app\api` | الـ endpoints |
| `app\services` | خطوات الشغل والحفظ |
| `app\domain` | الحسابات: الطرق الستة، الـ optimizer، STRIDE وSPOF، قاعدة الـ BIA، الختم |
| `app\db` و `migrations` | جداول الـ database |
| `config` | جداول الطرق الستة والقواعد بتاعتنا |
| `tests` | الاختبارات |
| `docs` | التوثيق |

## كل stage ملفاته الأساسية فين

| Stage | المطلوب | الملف الأساسي |
|---|---|---|
| 0 | تجهيز وتحليل | `docs\RTM.md`، `docs\FIXTURES_REVIEW.md` |
| 1 | الـ risk register وNIST (M10-01) | `app\domain\methodologies\nist.py` |
| 2 | الـ finding يرفع الـ risk (M10-03) | `app\services\findings.py` |
| 3 | الـ containment والـ patch يقللوا الـ residual (M10-04) | `app\services\incidents.py`، `app\services\patches.py` |
| 4 | `RTO + WRT <= MTD` (M12-01) | `app\domain\bia.py` |
| 5 | الـ treatments وموافقة الـ CISO (M11-01، M11-03) | `app\services\treatments.py`، `app\services\approvals.py` |
| 6 | الـ optimizer في حدود الميزانية (M11-02) | `app\domain\optimizer.py`، `app\services\optimizer.py` |
| 7 | الطرق الستة، وSTRIDE وSPOF (M10-01، M10-02) | `app\domain\methodologies`، `app\domain\threat_model.py` |
| 8 | خطط الرجوع والعقود وساعات البلاغ وتقرير ما بعد الحادث (M12-02، M12-03، M12-04) | `app\domain\recovery.py`، `sla.py`، `breach.py`، `aar.py` |
| 9 | الـ dashboard وقصة كل risk بالترتيب (Timeline) وداتا الـ demo والربط بجزء شهد | `app\services\dashboard.py`، `app\services\timeline.py`، `scripts\demo_data.py`، `app\services\compliance.py` |

## المشروع كله من مكان واحد
دوسة مزدوجة على `START_PROJECT.cmd`، وافتح http://127.0.0.1:8005 بس. جزءك وجزء شهد في نفس القايمة، ودخول مرة واحدة. الكود اللي بيجمعهم في `grc\risk\app\web\compliance_screens.py`.

## الواجهة الجديدة (React)
الكود في `grc\risk\frontend`، وشرح التشغيل والصفحات في `grc\risk\docs\FRONTEND_GUIDE_AR.md`.

## تشغيل المشروع
افتح PowerShell واكتب السطور دي واحد واحد:

```powershell
Set-Location "D:\Member5_GRC_Project\integrated-cybersecurity-platform"
.venv\Scripts\python.exe -m alembic -c grc/risk/alembic.ini upgrade head
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

1. سيب الشباك مفتوح، وافتح http://127.0.0.1:8005 في المتصفح.
2. افتح ملف `.env` بالـ Notepad، وانسخ القيمة اللي بعد `GRC_API_KEY=`، وادخل بيها.
3. عشان تقفل: Ctrl+C في نفس الشباك.

لو طلعت رسالة `DATABASE_NOT_READY`، شغّل سطر `alembic` تاني.

كده بيشتغل على SQLite. تشغيل PostgreSQL مشروح في `grc\risk\README.md`.

## داتا جاهزة للـ demo
بتشتغل على database لوحدها، فالداتا بتاعتك ما بتتلمسش. الشباك الأول:

```powershell
Set-Location "D:\Member5_GRC_Project\integrated-cybersecurity-platform"
$env:GRC_DATABASE_URL = "sqlite:///grc_demo.db"
.venv\Scripts\python.exe -m alembic -c grc/risk/alembic.ini upgrade head
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

الشباك التاني:

```powershell
Set-Location "D:\Member5_GRC_Project\integrated-cybersecurity-platform"
.venv\Scripts\python.exe -m grc.risk.scripts.demo_data
```

كل الداتا دي synthetic. لو عايز تعيدها من الأول، اقفل السيرفر وامسح `grc_demo.db`.

## ربطه بجزء شهد
مرة واحدة بس، عشان يتعمل الـ key بتاع الربط (مش بيغيّر الـ keys القديمة):

```powershell
.venv\Scripts\python.exe -m grc.risk.scripts.make_signing_key
```

محتاج شباكين PowerShell. الأول لجزء شهد:

```powershell
Set-Location "D:\Member5_GRC_Project\integrated-cybersecurity-platform"
$env:RISK_URL = "http://127.0.0.1:8005"
.venv\Scripts\python.exe -m uvicorn grc.compliance.web:app --port 8004
```

والتاني لجزءك:

```powershell
Set-Location "D:\Member5_GRC_Project\integrated-cybersecurity-platform"
.venv\Scripts\python.exe -m alembic -c grc/risk/alembic.ini upgrade head
$env:COMPLIANCE_URL = "http://127.0.0.1:8004"
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

1. ادخل على جزءك، وافتح **Compliance**، ودوس **Get the newest data**.
2. افتح أي risk، ومن **Compliance controls** اختار الـ control ودوس **Link control**.
3. في جزء شهد افتح **Risks**، ودوس **Get the newest data from the risk part**. الـ findings والـ incidents والـ risks بتوعك هيظهروا عندها.
4. لو جزء شهد مقفول: من نفس الشاشة ارفع `grc\risk\sample_data\compliance_export.json`.

الربط بيعرض الـ control والمواد القانونية جنب الـ risk، وما بيغيرش مستوى الـ risk.

## تشغيله بـ Docker
محتاج Docker Desktop متسطب وشغال. Docker متسطب على جهازك، واتجرب عليه وعلى GitHub ونجح. افتح Docker Desktop واستنى **Engine running**، وبعدها:

```powershell
docker compose up -d --build --wait grc-risk grc-compliance
```

- جزءك: http://127.0.0.1:8005 ، وجزء شهد: http://127.0.0.1:8004
- الربط بين الاتنين شغال جوه Docker في الاتجاهين، بنفس الزراير اللي فوق. وكل واحد له database لوحده.
- لو الـ database فاضية وعايز قصة الـ demo: `.venv\Scripts\python.exe -m grc.risk.scripts.demo_data`
- الـ database جوه Docker منفصلة عن اللي بتشتغل بيها من غيره، فهتبدأ فاضية.
- عشان تقفلهم: `docker compose stop grc-risk grc-compliance`

## تشغيل الاختبارات

```powershell
.venv\Scripts\python.exe -m pytest grc/risk/tests -q
```

## تذاكر منين للـ oral
1. `docs\DEFENSE_NOTES.md`: الأسئلة المتوقعة وأمثلة محلولة. ومعاه دليل M10 ودليل M11 ودليل M12 للتجربة خطوة بخطوة.
2. `docs\RTM.md`: كل مطلوب وحالته.
3. `docs\OPEN_QUESTIONS.md`: اللي لسه محتاج رد.

## ما تعملش كده
- ما تمسحش `.env` وما تبعتوش لحد: فيه الـ keys ومفتاح ختم الـ CISO.
- ما تمسحش فولدر `.git`: ده تاريخ المشروع كله.
- ما تعدّلش في `shared` أو `fixtures` أو `main.py`: دول بتوع Member 1.
