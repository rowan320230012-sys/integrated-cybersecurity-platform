# دليل المشروع كله من مكان واحد (Risk + Compliance)

كل الداتا synthetic، ومكتوب فوق في كل صفحة **Synthetic demo data**.

## التشغيل
1. افتح Docker Desktop، وبعدها دوسة مزدوجة على `START_PROJECT.cmd` (موجود في `grc\risk`).
2. افتح http://127.0.0.1:8005
3. افتح ملف `.env` بالـ Notepad، وانسخ القيمة اللي بعد `GRC_API_KEY=`، وادخل بيها. دي بتدخلك كـ CISO. `ADMIN_API_KEY` بتدخلك كـ admin، والـ admin مايقدرش يوافق أو يوقّع.
4. عشان تقفل: `STOP_PROJECT.cmd`. الداتا بتفضل.

العنوان ده فيه الجزئين: شغل Member 5 (M10، M11، M12) وشغل Member 4 (M08، M09)، بقايمة واحدة ودخول مرة واحدة. مش محتاج تسطّب Node.

## الصفحات
| الصفحة | بتعمل فيها إيه |
|---|---|
| Risk overview | تشوف الـ risks حسب المستوى، وإيه المستني قرار |
| Assets and risks | تضيف risk، وتفتح تفاصيله، وتربطه بـ finding أو incident |
| Risk assessment | تختار الطريقة والقيم، والـ backend بيحسب المستوى ويوري الخطوات |
| Threat modeling | STRIDE لكل asset، ومنها تضيف risk |
| Risk history | رسم المستويات، والـ timeline، والـ audit log |
| Risk treatment | Mitigate أو Transfer أو Avoid أو Accept، وتبدأ وتخلّص |
| Budget optimization | تضيف safeguards وميزانية، وتاخد أحسن خطة |
| Approvals | الـ CISO يوافق أو يرفض باسم وسبب وختم |
| Business impact | قاعدة RTO + WRT <= MTD |
| Recovery planning | خطط الرجوع، والـ business services، والمواقع البديلة |
| Vendor SLAs | تفحص العقد وتسجل الـ downtime |
| Incidents | الـ incidents والـ findings اللي وصلت، وتسجيل الـ patch retest |
| Breach notification | عداد البلاغ القانوني، وفريق الـ CSIRT |
| After-action reports | تكتب التقرير وتوقّعه وتنزّله PDF |

### قسم Compliance (شغل شهد)
| الصفحة | بتعمل فيها إيه |
|---|---|
| Controls and risks | كل control وحالته والـ risks المربوطة بيه، وزرار **Update both parts** |
| Compliance overview | ملخص القوانين والمعايير والـ drift |
| Knowledge base | المواد القانونية، والبحث، ورفع PDF |
| Mappings | المواد المتشابهة بين القوانين |
| Gaps and drift | الناقص، وتغيير حالة الـ control |
| Policies | الـ policies والـ standards والـ SOPs |
| Traceability | السلسلة من المادة لحد الـ risk |
| Conflicts | التعارض بين الاحتفاظ بالداتا ومسحها |
| AI models | سجل الـ AI models |
| Risks seen by compliance | الـ risks اللي وصلت لجزء شهد |
| Ask | البحث في المواد بسؤال |

## إزاي الجزئين بيشتغلوا مع بعض
دوس **Update both parts** في **Controls and risks**. جزء شهد بياخد الـ findings والـ incidents والـ risks، وبعدها جزءك بياخد الـ controls والـ gaps. الداتا بتتبدّل لما تدوس بس، ومستوى الـ risk ما بيتغيرش بالزرار ده.

لو جزء شهد واقف، صفحاته بس اللي بتقف وتظهر رسالة، وباقي الصفحات شغالة.

## جولة سريعة للـ demo
1. **Assets and risks**: ضيف risk.
2. **Assess**: اختار NIST والقيم والسبب.
3. **Treat**: اعمل خطة، أو Accept.
4. **Approvals**: وافق كـ CISO، وشوف الختم.
5. **Risk history**: هتلاقي كل اللي عملته بالترتيب.

## لو حصلت مشكلة
- **This page could not be opened**: السيرفر واقف أو اتحدّث. شغّله ودوس **Reload page**.
- **Your session ended**: السيرفر عمل restart. ادخل بالـ key تاني.
- الشاشات القديمة لسه موجودة على http://127.0.0.1:8005/ui/dashboard

## حاجات تقولها بصراحة
- الـ incidents والـ findings بتوصل بـ webhook، فمش بتتكتب من الواجهة.
- الجزئين لسه 2 services بـ 2 databases ورا عنوان واحد، عشان كل جزء يقدر يشتغل لوحده.
- كود شهد ما اتغيرش.
- الواجهة مش بتحسب مستويات. الحساب كله في الـ backend وعليه tests.
