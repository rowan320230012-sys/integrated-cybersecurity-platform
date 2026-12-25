# دليل M10: كل feature وإزاي تجربها

كل البيانات synthetic. نسخة من الدليل اللي على جهاز Member 5، والمسارات فيه بتاعة الجهاز ده.

## شغّل المشروع الأول
نفس الخطوات في `START_HERE.md` (سطر `alembic` مهم، لأن فيه جدول جديد)، وبعدها افتح http://127.0.0.1:8005 وادخل بالـ `GRC_API_KEY`.

## 1. Asset and Risk Management
**الفكرة:** الـ assets بتيجي من ملف Member 1. إنت بتضيف risks عليها، وكل risk ليه owner وSTRIDE.

**جرّب:** Risks ثم Add risk. اختار `web-portal-01` وSTRIDE = Information disclosure، واكتب عنوان ووصف. سيب الـ risk ده، هنكمّل عليه.

## 2. الطرق الستة
**الفكرة:** كل طريقة ليها inputs وجدول ومقياس خاص بيها. مفيش likelihood × impact واحدة للكل، ومينفعش تقارن نتيجة طريقة بالتانية.

| الطريقة | بتحسب إزاي | المصدر |
|---|---|---|
| NIST SP 800-30 | جدولين ورا بعض: G-5 وبعده I-2 | رسمي |
| ISO 27005 | خطوات الـ ISO، وفي الآخر مقارنة بحد القبول | الخطوات من ISO. الأرقام اختيارنا (جدول NIST) |
| OCTAVE Allegro | كل impact area ليها ترتيب × قيمة، ونجمعهم، وبعدها Pool من 1 لـ 4 | رسمي |
| CRAMM | جدول واحد بـ 3 مدخلات، والنتيجة من 1 لـ 7 | ورقة بحثية، مش الكتاب الرسمي |
| MEHARI | inherent من غير أي حماية، وresidual بعد 4 عوامل حماية | رسمي |
| EBIOS RM | مكان الـ severity والـ likelihood على grid | رسمي، ومكتوب عليه EXAMPLE |

**جرّب:** افتح الـ risk، ومن "Use another method" اختار CRAMM، وحط: 9 وHigh وMedium. المفروض يطلع **Measure of risk 6**.

**جرّب OCTAVE:** Reputation = Medium، Fines = High، والباقي Low، وProbability = Medium. المفروض الـ score يطلع **23** و**Pool 2**، وده نفس المثال المطبوع في التقرير الرسمي صفحة 57.

بعد OCTAVE، ارجع قيّم بـ CRAMM تاني بنفس القيم عشان الخطوات الجاية.

صفحة **Methods** فيها كل الجداول والأوزان والمصادر.

## 3. الـ Dynamic updates، والـ Inherent والـ Residual
**الفكرة:** الـ finding بيرفع الـ inherent. والـ containment بيقلل الـ residual بس، لأن الثغرة لسه موجودة.

**جرّب** في شباك PowerShell تاني، والمشروع شغال:

```powershell
Set-Location "D:\Member5_GRC_Project\integrated-cybersecurity-platform"
.venv\Scripts\python.exe -m grc.risk.scripts.send_sample_finding
```

افتح الـ risk تاني: الـ inherent بقى من 6 لـ **7**. وبعدها:

```powershell
.venv\Scripts\python.exe -m grc.risk.scripts.send_sample_incident
```

الـ residual بقى **6**، والـ inherent فضل 7.

**الـ patch:** لما الثغرة تتصلّح ونعيد اختبارها، الـ finding بيبطّل يرفع الـ residual.

**جرّب:**
1. في نفس الـ risk، قيّم بـ NIST: Moderate ثم Low ثم High. يطلع inherent = **High** وresidual = **Moderate**، لأن الـ finding والـ containment محسوبين.
2. تحت Verified findings، املا "Record a patch check": اختار Verified، ووقت بعد تاريخ الـ finding (مثلًا 2026-12-05 10:00)، واكتب الدليل.
3. الـ residual ينزل لـ **Low**، والـ inherent يفضل High.
4. سجّل Failed بوقت أحدث: الـ residual يرجع Moderate.

ملحوظة: في مثال CRAMM اللي فوق (9، High، Medium) الـ residual هيفضل 6 بعد الـ patch، لأن الخانتين في الجدول قيمتهم 6.

في بعض الطرق المستوى ممكن ما يتغيّرش، لأن خانات الجدول واسعة. الشاشة بتقول ده.

## 4. الـ History
**الفكرة:** كل حساب صف جديد فيه الطريقة والقيم والجدول والسبب. الكود مش بيعدّل ولا بيمسح صف قديم.

**جرّب:** آخر صفحة الـ risk، قسم History.

## 5. SPOF
**الفكرة:** لو asset وقع، مين هيقف معاه؟ بنمشي على الـ dependencies لحد الآخر.

**جرّب:** افتح Threat model. أول واحد `dc-01`، و**8 assets** معتمدين عليه.

بنقول "possible" لأن ملف الـ assets مش بيقول لو فيه نسخة احتياطية.

## 6. STRIDE
**الفكرة:** قاعدة Microsoft: الـ process عليه الست أنواع، والـ database عليها 3 بس (Tampering وInformation disclosure وDenial of service).

**جرّب:** في نفس الصفحة افتح أي نوع، هتلاقي السؤال و"Add risk" بيملأ لك الفورم. مفيش حاجة بتتحفظ غير لما تدوس حفظ.

## الاختبارات

```powershell
.venv\Scripts\python.exe -m pytest grc/risk/tests/test_methods.py grc/risk/tests/test_threat_model.py -q
```

ومقارنة الجداول بالمصادر:

```powershell
.venv\Scripts\python.exe grc/risk/scripts/verify_method_tables.py ..\references
```

## قول ده بصراحة في الـ oral
1. دي خطوة الحساب من كل طريقة، مش تطبيق رسمي كامل ليها.
2. مصفوفة CRAMM من ورقة بحثية، وفيه ورقة تانية فيها أرقام مختلفة.
3. ما قريناش ISO 27005 الكامل لأنه مدفوع. الأرقام فيه اختيارنا.
4. مقدار تأثير الـ finding والـ containment قاعدة من عندنا، مش من الـ SRS ولا من الطرق.
5. مفيش AI في STRIDE وSPOF، دي قواعد ثابتة. الـ SRS كاتب "AI-Assisted"، فاسأل الدكتور.
6. نتيجة الـ patch حد بيسجّلها بإيده. مش بتيجي من الـ Blue Team أوتوماتيك، لأن صيغة الـ incident المشتركة مفيهاش نتيجة patch.
