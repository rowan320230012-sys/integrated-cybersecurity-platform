# دليل M11: كل feature وإزاي تجربها

كل البيانات synthetic. نسخة من الدليل اللي على جهاز Member 5. التكلفة والميزانية أرقام من غير عملة (Q4).

## الفكرة في سطر
كل risk بنختار له treatment. ولو الفلوس محدودة، الـ optimizer بيقول أنهي حلول تقلل أكبر خطر من غير ما تعدّي الميزانية.

## شغّل المشروع الأول
نفس الخطوات في `START_HERE.md`. مهم: شغّل `pip install -r grc/risk/requirements-dev.txt` تاني عشان PuLP، وسطر `alembic` عشان الجداول الجديدة.

## 1. الاستراتيجيات الأربعة (M11-01)
| الاستراتيجية | معناها | مثال |
|---|---|---|
| Mitigate | نقلل الخطر | نركّب WAF |
| Transfer | حد تاني يشيل جزء منه | cyber insurance أو outsourcing |
| Avoid | نوقف النشاط نفسه | نقفل سيرفر قديم |
| Accept | نقبل الخطر زي ما هو | لازم الـ CISO يوافق |

## 2. موافقة الـ CISO (M11-03)
الـ Accept بيفضل `PENDING_CISO_APPROVAL` لحد ما الـ CISO يكتب اسمه وسببه. الـ admin مايقدرش يوافق. القرار عليه ختم HMAC يكشف أي تعديل بعده.

## 3. تقدير التأثير (M11-02)
الـ **safeguard** هو حل مقترح، وليه تكلفة وتأثير متوقع. إنت بتكتب الـ inputs المتوقعة بعد الحل والسبب، والكود بيرجع **لجدول الطريقة نفسها** ويطلع الـ residual المتوقع. مفيش نسبة زي "بيقلل 40%" في أي مكان.

ده **تقدير**. الـ residual الحقيقي مابيتغيرش غير لما تقيّم الـ risk من جديد أو ييجي دليل (Q13).

## 4. الـ optimizer (M11-02)
بيستخدم PuLP ومعاه CBC، يعني integer linear programming: كل safeguard يا 1 (نختاره) يا 0.

1. أكبر عدد levels ينزل، والتكلفة ماتعدّيش الميزانية.
2. لو اتعادلوا: الأرخص. ولو اتعادلوا: الأقل عددًا.
3. **Requires:** مينفعش تختار ده من غير ده. **Never both:** مينفعش الاتنين مع بعض.
4. لو حلّين بيغيّروا نفس الـ input، بنحسب الأحسن مرة واحدة، مش بنجمعهم.
5. بعد الـ solver، الكود بيراجع الميزانية والشروط تاني بأرقام صحيحة، والـ database كمان بترفض تكلفة أكبر من الميزانية.

كل run على طريقة واحدة، لأن درجات الطرق المختلفة ماتتقارنش.

## جرّب بنفسك
ضيف 3 risks وقيّمهم بـ CRAMM:

| Risk | Asset value | Threat | Vulnerability | النتيجة |
|---|---|---|---|---|
| Portal data leak | 8 | High | High | 6 |
| Mail phishing | 6 | Very High | High | 6 |
| Old backup server | 4 | Medium | Medium | 3 |

من **Optimizer** ضيف 5 safeguards:

| الاسم | Strategy | التكلفة | القيم المتوقعة | الشرط |
|---|---|---|---|---|
| Web application firewall | Mitigate | 3000 | Portal: vulnerability = Low | |
| MFA for all users | Mitigate | 4000 | Portal: threat = Low، وMail: threat = Medium | |
| Phishing monitoring | Mitigate | 2000 | Mail: vulnerability = Low | Requires: MFA |
| Outsourced mail security | Transfer | 5000 | Mail: threat = Low وvulnerability = Low | Never both: MFA |
| Stop the old backup server | Avoid | 1000 | Backup: threat = Very Low | |

المفروض يطلع:

| الميزانية | التكلفة | levels نزلت | المختار |
|---|---|---|---|
| 0 | 0 | 0 | ولا حاجة |
| 1000 | 1000 | 1 | Stop backup |
| 6000 | 6000 | 4 | Outsourced mail + Stop backup |
| 7000 | 6000 | 4 | نفس الخطة: الألف الزيادة مش بتقلل خطر أكتر |
| 9000 | 9000 | 5 | اللي فاتوا + WAF |

في صفحة النتيجة هتلاقي سبب كل حل اتختار أو اترفض، وأقل ميزانية تجيب تحسين أكتر. دوس **Start** عشان يفتح فورم الـ treatment متعبّي. مفيش حاجة بتتحفظ غير لما تدوس Save.

## حدود لازم تقولها
- قياس "تقليل الخطر" بعدد الـ levels **اختيارنا**، مش من الـ SRS ولا من الطرق (Q16). ومعناه إن نزول 7 لـ 6 بيتحسب زي 3 لـ 2.
- جودة النتيجة من جودة التقدير اللي الشخص كتبه.
- مفيش ROI بالفلوس، تقليل خطر بس (Q10).
- الحدود: 20 safeguard لكل طريقة، و5 لكل risk، و50 risk في الـ run، و45 ثانية. لو الحل ماتثبتش إنه الأحسن في الوقت ده، بيرفض ومايعرضش حل ناقص.
- الـ run نصيحة: مابيغيرش أي level ومابيبدأش أي treatment.

## الملفات
| الملف | بيعمل إيه |
|---|---|
| `app/domain/treatment_effect.py` | الـ residual المتوقع من جدول الطريقة |
| `app/domain/optimizer.py` | الـ ILP والشرح |
| `app/services/optimizer.py` | القراءة والحفظ والـ audit |
| `app/api/optimizer.py` | الـ endpoints |
| `config/treatment_effects.json` | القواعد اللي اخترناها |
| `tests/test_optimizer.py` | المقارنة بالـ brute force |
