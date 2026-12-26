# DexFinder

**DexFinder** là thư viện Java **1 file duy nhất**, **0 thư viện phụ thuộc (zero dependencies)**, viết thuần **Java 7** (tương thích hoàn toàn với **AIDE**, **Android Studio**, **Gradle** và JVM) dùng để tìm kiếm `Class`, `Method`, `Field` và `Resource ID` trực tiếp từ file APK / DEX (hỗ trợ Multi-DEX `classes.dex`, `classes2.dex`, ... và `resources.arsc`).

Được thiết kế cho việc viết **Xposed Module**, **LSPosed**, **LSPlant / ShadowHook**, hoặc **ReVanced-style Patcher** giúp tìm lại chính xác tên class/method/field sau khi app bị làm rối (R8 / ProGuard / DexGuard).

---

## Tính năng nổi bật

- **1 file duy nhất (`DexFinder.java`)**: chỉ cần copy vào project và dùng ngay, không cần native `.so` hay thư viện ngoài.
- **Thuần Java 7**: không dùng lambda, `var`, `java.nio.file`, `Stream` — biên dịch mượt trên cả **AIDE** cũ trên điện thoại lẫn Gradle hiện đại.
- **Multi-DEX + `resources.arsc` tích hợp sẵn**: tự động quét tất cả `classes*.dex` và parse bảng tài nguyên `resources.arsc` (hỗ trợ cả định dạng chuẩn, `FLAG_SPARSE`, `FLAG_OFFSET16`, và `FLAG_COMPACT` trên Android 13+).
- **Fingerprint đầy đủ như ReVanced / DexKit**: lọc theo chuỗi, thứ tự gọi hàm, opcode Dalvik (có wildcard `ANY_OPCODE`), hằng số (`int`/`long`/`float`/`double`), `try-catch`, `switch` keys, `new-instance`/`check-cast`/`instance-of`, giá trị khởi tạo `static final`, giá trị bên trong Annotation (`@SerializedName`, `@GET`, ...), Parameter Annotation, Generic Signature (`dalvik.annotation.Signature`), và điều kiện phủ định (`NOT`) / HOẶC (`OR`).
- **Tối ưu tốc độ**: hỗ trợ `BatchQuery` (quét 1 lượt duy nhất cho nhiều truy vấn) và `saveCache` / `loadCache` (lưu cache theo dấu vân tay `length:lastModified` của APK).

---

## Cài đặt

Copy file `src/main/java/de/robv/android/xposed/DexFinder.java` vào thư mục mã nguồn project của bạn (có thể đổi dòng `package` ở đầu file nếu muốn).

---

## 1. Khởi tạo & Nạp dữ liệu

```java
// Mở trực tiếp từ file APK (tự nạp classes*.dex + resources.arsc)
DexFinder finder = DexFinder.open(lpparam.appInfo.sourceDir);
try {
    int dexCount = finder.getDexCount();
    int classCount = finder.getClassCount();
    int resCount = finder.getResourceCount();
    // ... thực hiện tìm kiếm ...
} finally {
    finder.close(); // giải phóng bộ nhớ sau khi dùng xong
}
```

Các cách nạp bổ sung:
- `DexFinder.open(File apkFile)` / `DexFinder.open(String apkPath)`: mở APK.
- `finder.addApk(File/String)`: nạp thêm split APK (ví dụ `split_config.*.apk`).
- `DexFinder.fromDexBytes(byte[] dexBytes)` / `finder.addDexBytes(byte[])`: nạp trực tiếp từ mảng byte DEX trong bộ nhớ.
- `DexFinder.fromDexFiles(List<File>)` / `finder.addDexFile(File)`: nạp từ các file `.dex` rời.
- `finder.addResourcesArsc(byte[])`: nạp thủ công `resources.arsc` nếu không mở từ APK.
- `finder.getResourceId("id", "btn_login")` / `finder.getResourceName(0x7f080012)`: tra cứu qua lại giữa tên tài nguyên và mã ID.

---

## 2. Tìm kiếm Class (`ClassQuery`)

Khởi tạo qua `DexFinder.classQuery()`, chạy bằng `finder.findClass(query)` (trả về kết quả đầu tiên) hoặc `finder.findClasses(query[, limit])`.

| Nhóm | Phương thức | Mô tả |
| :--- | :--- | :--- |
| **Tên & Package** | `packagePrefix(prefix)` | Class nằm trong package chỉ định |
| | `excludePackage(prefixes...)` | Bỏ qua các package (ví dụ `androidx.`, `com.google.`) |
| | `nameEquals(name)` | Tên class khớp chính xác (Java name hoặc DEX descriptor) |
| | `nameContains(sub)` | Tên class chứa chuỗi con |
| | `nameMatches(regex)` | Tên class khớp biểu thức chính quy |
| | `sourceFile(fileName)` | Khớp tên file nguồn (ví dụ `"MainActivity.java"`) |
| **Kế thừa & Interface** | `extendsClass(superClass)` | Kế thừa trực tiếp class cha |
| | `extendsRecursive(superClass)` | Kế thừa class cha ở bất kỳ cấp nào |
| | `implementsInterface(ifaces...)` | Cài đặt interface (đệ quy qua cả class cha và super-interface) |
| | `implementsDirectInterface(ifaces...)` | Cài đặt trực tiếp interface |
| | `notExtends(superClass)` | Không kế thừa class chỉ định |
| | `notImplements(ifaces...)` | Không cài đặt các interface chỉ định |
| **Access Flags** | `accessFlags(required, forbidden)` | Lọc theo bitmask cờ `ACC_*` |
| | `isPublic` / `isFinal` / `isAbstract` / `isInterface` / `isEnum` | Lọc nhanh theo trạng thái boolean |
| **Field & Method** | `fieldCount(min, max)` / `methodCount(min, max)` | Số lượng field / method trong class |
| | `hasFieldType(types...)` | Có chứa các kiểu field (bất kỳ) |
| | `hasStaticFieldType(types...)` / `hasInstanceFieldType(types...)` | Có chứa kiểu static field / instance field |
| | `hasFieldName(names...)` | Có chứa tên field cụ thể |
| | `hasStaticFieldValue(values...)` | Có `static final` field khởi tạo bằng giá trị chỉ định (`String`, `int`, `long`, `float`, `double`, `boolean`) |
| | `hasMethod(MethodQuery)` | Class phải chứa ít nhất 1 method khớp `MethodQuery` con |
| **Chuỗi, Lời gọi & Type** | `hasString(strings...)` | Chứa TẤT CẢ các chuỗi chính xác (AND) |
| | `hasAnyString(strings...)` | Chứa ÍT NHẤT 1 chuỗi trong danh sách (OR) |
| | `notHasString(strings...)` | Không được chứa các chuỗi này (NOT) |
| | `hasStringContains(subs...)` / `hasStringRegex(regex)` | Chứa chuỗi con / khớp regex |
| | `callsMethod(targets...)` / `callsAnyMethod(targets...)` | Gọi tất cả (AND) / gọi ít nhất 1 (OR) method |
| | `usesType(types...)` | Tham chiếu đến các kiểu (`new-instance`, `check-cast`, ...) |
| **Annotation & Generics** | `hasAnnotation(anns...)` | Class được gắn các annotation chỉ định |
| | `hasAnnotationValue(ann, key, val)` | Annotation có phần tử `key == val` (`key = null` để khớp mọi phần tử) |
| | `hasAnnotationValueContains(ann, key, sub)` | Phần tử annotation chứa chuỗi con `sub` |
| | `hasGenericSignatureContains(sub)` | Generic signature (`dalvik.annotation.Signature`) chứa `sub` |

### Ví dụ `ClassQuery`

```java
List<DexFinder.ClassMatch> targets = finder.findClasses(
    DexFinder.classQuery()
        .excludePackage("androidx.", "android.", "com.google.")
        .extendsRecursive("android.app.Activity")
        .implementsInterface("android.view.View$OnClickListener")
        .hasStringContains("vip_status")
        .notHasString("debug_only")
        .hasStaticFieldValue("API_V2")
        .hasAnnotationValue("Lcom/google/gson/annotations/SerializedName;", "value", "user_info")
        .hasMethod(
            DexFinder.methodQuery()
                .overrides("android.view.View$OnClickListener", "onClick", "android.view.View")
        )
);
```

---

## 3. Tìm kiếm Method (`MethodQuery` — kiểu ReVanced Fingerprint)

Khởi tạo qua `DexFinder.methodQuery()`, chạy bằng `finder.findMethod(query)` hoặc `finder.findMethods(query[, limit])`.

| Nhóm | Phương thức | Mô tả |
| :--- | :--- | :--- |
| **Phạm vi Class** | `inClass(className)` | Chỉ tìm trong 1 class cụ thể |
| | `inPackage(prefix)` / `excludePackage(prefixes...)` | Bao gồm / loại trừ theo package |
| | `classQuery(ClassQuery)` | Class chứa method phải khớp `ClassQuery` |
| **Tên & Loại** | `nameEquals` / `nameContains` / `nameMatches(regex)` | Lọc theo tên method |
| | `isConstructor(v)` / `isStaticInitializer(v)` | Lọc `<init>` / `<clinit>` |
| **Access Flags** | `accessFlags(req, forb)` | Lọc theo bitmask `ACC_*` |
| | `isPublic` / `isPrivate` / `isStatic` / `isFinal` / `isAbstract` / `isNative` / `isSynchronized` / `isSynthetic` / `isBridge` | Lọc nhanh theo cờ boolean |
| **Chữ ký & Override** | `returnType(type)` | Kiểu trả về (`"void"`, `"boolean"`, `"java.lang.String"`, ...) |
| | `noArgs()` / `paramCount(min, max)` | Không tham số / giới hạn số lượng tham số |
| | `params(types...)` | Đúng thứ tự kiểu tham số, hỗ trợ wildcard `"*"` |
| | `paramsContain(types...)` | Chứa các kiểu tham số (không quan trọng thứ tự) |
| | `overrides(superOrIf, methodName, params...)` | Tìm method ghi đè từ class cha hoặc interface |
| **Chuỗi (Strings)** | `hasString(s...)` / `hasAnyString(s...)` / `notHasString(s...)` | Chuỗi chính xác: AND / OR / NOT |
| | `hasStringContains(subs...)` / `hasStringRegex(regex)` | Chứa chuỗi con / khớp regex |
| | `hasStringMinCount(n)` | Số lượng chuỗi tối thiểu trong method |
| **Lời gọi (Invokes)** | `callsMethod(t...)` / `callsAnyMethod(t...)` / `notCallsMethod(t...)` | Gọi method: AND / OR / NOT (hỗ trợ tên hàm, `owner->name`, hoặc full signature) |
| | `callsMethodAtLeast(target, minCount)` | Gọi 1 method tối thiểu `minCount` lần |
| | `invokesOrder(targets...)` | Gọi đúng thứ tự các method |
| **Field & Hằng số** | `readsField(f...)` / `writesField(f...)` | Đọc (`iget*`/`sget*`) / ghi (`iput*`/`sput*`) theo tên, kiểu hoặc `Lowner;->name:Ltype;` |
| | `usesLiteral(long...)` | Dùng hằng số nguyên (`const/4`, `const/16`, `const`, `const-wide*`) |
| | `usesFloat(float...)` / `usesDouble(double...)` | Dùng hằng số thực `float` / `double` |
| | `usesResource(type, name)` / `usesResourceId(int)` | Dùng mã Resource ID (tự tra từ `resources.arsc` hoặc truyền mã `0x7f...`) |
| **Bytecode & Luồng** | `instructionCount(min, max)` | Tổng số lệnh Dalvik trong method |
| | `usesType(types...)` | Tham chiếu bất kỳ kiểu nào (`new-instance`, `check-cast`, `const-class`, ...) |
| | `createsInstance(types...)` | Có lệnh `new-instance` tạo đối tượng của kiểu chỉ định |
| | `castsTo(types...)` | Có lệnh `check-cast` ép kiểu sang kiểu chỉ định |
| | `checksInstanceOf(types...)` | Có lệnh `instance-of` kiểm tra kiểu chỉ định |
| | `catchesException(exTypes...)` | Bảng `try-catch` có bắt loại Exception chỉ định |
| | `hasSwitchKeys(keys...)` | Có lệnh `packed-switch` hoặc `sparse-switch` chứa các nhánh `case` này |
| | `opcodes(String...)` / `opcodes(int...)` | Khớp chuỗi lệnh Smali **liền kề** bằng tên chữ (ví dụ `"const-string"`, `"*"`, `"invoke-virtual"`, `"move-result"`) hoặc mã hex |
| | `hasOpcodesInOrder(String...)` / `hasOpcodesInOrder(int...)` | Khớp chuỗi lệnh Smali **đúng thứ tự** (không cần đứng sát nhau) |
| **Gần nhau (Proximity)** | `hasStringNearCall(str, call[, maxGap])` | Tìm `const-string` mang đúng chuỗi `str` và trong vòng `1..maxGap` lệnh ngay sau đó (mặc định `6`) có gọi `call` |
| | `hasStringContainsNearCall(sub, call, maxGap)` | Giống trên nhưng khớp chuỗi con `sub` |
| | `hasCallNearString(call, str, maxGap)` | Tìm lời gọi `call` và ngay sau đó trong vòng `maxGap` lệnh có `const-string` mang chuỗi `str` |
| | `hasLiteralNearCall(lit, call, maxGap)` | Tìm hằng số / Resource ID `lit` và ngay sau đó trong vòng `maxGap` lệnh có gọi `call` (ví dụ `findViewById`) |
| **Annotation & Generics** | `hasAnnotation(anns...)` | Method có annotation chỉ định |
| | `hasAnnotationValue(ann, key, val)` / `hasAnnotationValueContains(...)` | Khớp giá trị bên trong annotation (ví dụ `@GET("/api/login")`) |
| | `hasParamAnnotation(anns...)` | Tham số của method có gắn annotation chỉ định |
| | `hasGenericSignatureContains(sub)` | Generic signature của method chứa `sub` |

### Ví dụ `MethodQuery`

```java
DexFinder.MethodMatch loginMethod = finder.findMethod(
    DexFinder.methodQuery()
        .excludePackage("androidx.", "com.google.")
        .isStatic(false)
        .isSynthetic(false)
        .returnType("boolean")
        .params("android.content.Context", "*", "java.lang.String")
        .hasString("auth_token")
        .notHasString("guest_mode")
        .usesResource("id", "btn_login")
        .usesFloat(1.5f)
        .createsInstance("org.json.JSONObject")
        .catchesException("org.json.JSONException")
        .invokesOrder("put", "toString")
        .hasSwitchKeys(100, 200)
        // Gõ thẳng tên lệnh Smali (không cần nhớ mã 0x), dùng "*" cho 1 lệnh bất kỳ
        .opcodes("const-string", "*", "invoke-virtual", "move-result")
        // Hoặc kiểm tra chặt: chuỗi "helo" đứng cách lời gọi "equals" tối đa 5 lệnh
        .hasStringNearCall("helo", "equals", 5)
);
```

### Ví dụ so sánh `opcodes`, `hasOpcodesInOrder` và `hasStringNearCall`

```java
// 1. Khớp chặt nhất: đúng const-string "helo" và phía dưới trong vòng 5 lệnh có gọi String.equals
DexFinder.MethodMatch m1 = finder.findMethod(
    DexFinder.methodQuery()
        .hasStringNearCall("helo", "Ljava/lang/String;->equals", 5)
);

// 2. Khớp 3 dòng Smali đứng sát nhau bằng tên chữ (không cần nhớ mã 0x1a / 0x6e / 0x0a)
DexFinder.MethodMatch m2 = finder.findMethod(
    DexFinder.methodQuery()
        .hasString("helo")
        .opcodes("const-string", "invoke-virtual", "move-result")
);

// 3. Khớp khi giữa const-string và invoke-virtual có xen đúng 1 lệnh bất kỳ ("*" hoặc "?")
DexFinder.MethodMatch m3 = finder.findMethod(
    DexFinder.methodQuery()
        .hasString("helo")
        .opcodes("const-string", "*", "invoke-virtual", "move-result")
);

// 4. Khớp đúng thứ tự từ trên xuống dưới (ở giữa có bao nhiêu lệnh cũng được)
DexFinder.MethodMatch m4 = finder.findMethod(
    DexFinder.methodQuery()
        .hasString("helo")
        .hasOpcodesInOrder("const-string", "invoke-virtual", "move-result")
);

// 5. Tìm method truyền Resource ID vào findViewById trong vòng 4 lệnh
int btnId = finder.getResourceId("id", "btn_login");
DexFinder.MethodMatch m5 = finder.findMethod(
    DexFinder.methodQuery()
        .hasLiteralNearCall(btnId, "findViewById", 4)
);
```

---

## 4. Tìm kiếm Field (`FieldQuery`)

Khởi tạo qua `DexFinder.fieldQuery()`, chạy bằng `finder.findField(query)` hoặc `finder.findFields(query[, limit])`.

| Phương thức | Mô tả |
| :--- | :--- |
| `inClass(className)` / `classQuery(ClassQuery)` | Giới hạn trong 1 class hoặc tập class khớp `ClassQuery` |
| `excludePackage(prefixes...)` | Bỏ qua package không cần tìm |
| `nameEquals` / `nameContains` / `nameMatches(regex)` | Lọc theo tên field |
| `typeEquals(typeNameOrDesc)` | Lọc theo kiểu dữ liệu của field |
| `isStatic` / `isPublic` / `isPrivate` / `isFinal` / `isSynthetic` / `accessFlags(req, forb)` | Lọc theo cờ truy cập |
| `initialValue(Object)` | Tìm `static final` field theo giá trị khởi tạo trong `static_values_off` |
| `hasAnnotation(anns...)` | Field có annotation chỉ định |
| `hasAnnotationValue(ann, key, val)` / `hasAnnotationValueContains(...)` | Khớp giá trị annotation (ví dụ `@SerializedName("is_premium")`) |
| `hasGenericSignatureContains(sub)` | Generic signature của field chứa `sub` (ví dụ `"Ljava/util/List<Lcom/app/User;>;"`) |

### Ví dụ `FieldQuery`

```java
// Tìm field bị đổi tên thành "a" hoặc "b" nhờ @SerializedName("is_pro")
DexFinder.FieldMatch isProField = finder.findField(
    DexFinder.fieldQuery()
        .typeEquals("boolean")
        .hasAnnotationValue("Lcom/google/gson/annotations/SerializedName;", "value", "is_pro")
);

// Tìm static final String có giá trị cố định
DexFinder.FieldMatch apiKeyField = finder.findField(
    DexFinder.fieldQuery()
        .isStatic(true)
        .isFinal(true)
        .initialValue("https://api.example.com/v2")
);
```

---

## 5. X-Refs & Tiện ích Reverse Engineering

```java
// Tìm tất cả class con (nhiều cấp) của 1 class
List<String> subs = finder.findSubclasses("android.app.Service");

// Tìm tất cả class cài đặt 1 interface
List<String> impls = finder.findImplementations("android.location.LocationListener");

// Tìm mọi method gọi tới 1 method mục tiêu
List<DexFinder.MethodMatch> callers = finder.findCallers("requestLocationUpdates");

// Tìm mọi method đọc / ghi vào 1 field
List<DexFinder.MethodMatch> readers = finder.findFieldReaders("Lcom/app/User;->isVip:Z");
List<DexFinder.MethodMatch> writers = finder.findFieldWriters("Lcom/app/User;->isVip:Z");

// Tìm mọi method sử dụng 1 chuỗi (true = khớp chính xác, false = chứa chuỗi con)
List<DexFinder.MethodMatch> strRefs = finder.findStringUsages("premium_unlocked", true);

// Tìm mọi method tham chiếu hoặc khởi tạo (new-instance) 1 class
List<DexFinder.MethodMatch> typeRefs = finder.findTypeUsages("com.app.BillingManager");
List<DexFinder.MethodMatch> news = finder.findInstancesOf("com.app.BillingManager");

// Lấy danh sách các method mà 1 MethodMatch gọi ra
List<String> callees = finder.findMethodCallees(loginMethod);

// Heuristic tìm field được đọc (iget-object/sget-object) ngay trước check-cast (từ SpeedBubble)
Set<String> strategies = finder.collectImplementorDescriptors("com.google.android.gms.location.FusedLocationProviderClient");
String fieldName = finder.findFieldBeforeCast(targetMethod, targetMethod.className, strategies);
```

---

## 6. Quét 1 lượt nhiều truy vấn (`BatchQuery`)

Khi cần tìm 10–30 class/method/field trên APK lớn (nhiều file DEX), dùng `BatchQuery` để duyệt toàn bộ DEX **đúng 1 lần duy nhất**:

```java
DexFinder.BatchResult res = finder.findBatch(
    DexFinder.batchQuery()
        .addClass("billingClass", DexFinder.classQuery().hasString("BILLING_OK"), 1)
        .addMethod("checkVip", DexFinder.methodQuery().returnType("boolean").hasString("is_vip"), 1)
        .addField("tokenField", DexFinder.fieldQuery().hasAnnotationValue(
                "Lcom/google/gson/annotations/SerializedName;", "value", "token"), 1)
);

DexFinder.ClassMatch billing = res.getClass("billingClass");
DexFinder.MethodMatch checkVip = res.getMethod("checkVip");
DexFinder.FieldMatch tokenField = res.getField("tokenField");
```

---

## 7. Tự động kiểm tra APK Update & Cache thông minh (`openCached`)

Thay vì phải tự đọc/ghi file cache như `LocationSource` hoặc mỗi lần mở app lại quét toàn bộ `classes*.dex`, hãy dùng **`DexFinder.openCached(...)`**.

Cơ chế hoạt động:
1. Kiểm tra dấu vân tay APK (`absolutePath:length:lastModified`) so với file cache.
2. **Nếu APK chưa update**: đọc ngay kết quả từ cache trong `<1ms`, **hoàn toàn không mở Zip hay parse DEX (Lazy Loading)**.
3. **Nếu APK vừa update (hoặc chưa có cache / thiếu key)**: tự động mở và parse DEX đúng 1 lần, quét tìm lại, rồi tự lưu cache mới xuống ổ đĩa.

### Cách 1: Tìm & tự cache từng mục hoặc cả Batch (khuyên dùng)

```java
// Mở ở chế độ tự check APK update (CHƯA parse DEX ngay)
DexFinder finder = DexFinder.openCached(
    lpparam.appInfo.sourceDir,
    lpparam.appInfo.dataDir,
    "dexfinder_hooks.cache"
);
try {
    // Quét 1 lượt + tự cache toàn bộ (lần mở app sau = 0ms không đọc DEX)
    DexFinder.CachedBatchResult res = finder.findBatchCached(
        DexFinder.batchQuery()
            .addClass("billing", DexFinder.classQuery().hasString("BILLING_OK"), 1)
            .addMethod("checkVip", DexFinder.methodQuery().returnType("boolean").hasString("is_vip"), 1)
            .addField("token", DexFinder.fieldQuery().hasAnnotationValue(
                    "Lcom/google/gson/annotations/SerializedName;", "value", "token"), 1)
    );

    // res.wasFromCache() == true nếu lấy từ cache, false nếu vừa quét lại do APK update
    DexFinder.CachedMethod checkVip = res.getMethod("checkVip");
    if (checkVip != null) {
        java.lang.reflect.Method m = checkVip.toMethod(lpparam.classLoader);
        XposedBridge.hookMethod(m, callback);
    }

    // Hoặc gọi lẻ từng mục (cũng tự check cache & lazy load DEX):
    DexFinder.CachedClass cls = finder.findClassCached("my_cls", DexFinder.classQuery().hasString("abc"));
    DexFinder.CachedMethod mtd = finder.findMethodCached("my_mtd", DexFinder.methodQuery().hasString("xyz"));
    DexFinder.CachedField fld = finder.findFieldCached("my_fld", DexFinder.fieldQuery().typeEquals("android.os.Handler"));
} finally {
    finder.close(); // tự động flushCache() nếu có thay đổi và giải phóng DEX
}
```

### Cách 2: Tự lưu giá trị tùy biến (ví dụ kết hợp `findFieldBeforeCast`)

```java
DexFinder finder = DexFinder.openCached(lpparam.appInfo.sourceDir, lpparam.appInfo.dataDir, "hooks.cache");
try {
    String controller, method, fusedField;
    if (!finder.isApkUpdated() && finder.hasCachedKeys("controller", "method", "fusedField")) {
        // APK chưa update -> lấy thẳng từ cache, không đụng tới file DEX
        controller = finder.getCachedValue("controller");
        method = finder.getCachedValue("method");
        fusedField = finder.getCachedValue("fusedField");
    } else {
        // APK vừa update -> tự động nạp DEX khi gọi findMethod
        DexFinder.MethodMatch m = finder.findMethod(
            DexFinder.methodQuery().hasString("GmmLocationControllerImpl.init")
        );
        Set<String> fusedTypes = finder.collectImplementorDescriptors("com.google.android.gms.location.FusedLocationProviderClient");
        controller = m.className;
        method = m.methodName;
        fusedField = finder.findFieldBeforeCast(m, m.className, fusedTypes);

        finder.putCachedValue("controller", controller)
              .putCachedValue("method", method)
              .putCachedValue("fusedField", fusedField);
    }
} finally {
    finder.close(); // tự lưu xuống file cache
}
```

Các phương thức quản lý cache đi kèm:
- `isApkUpdated()`: trả về `true` nếu APK đã đổi so với cache.
- `isDexLoaded()`: trả về `true` nếu DEX đã được nạp vào RAM.
- `hasCachedKey(key)` / `hasCachedKeys(keys...)`, `getCachedValue(key)`, `putCachedValue(key, val)`.
- `flushCache()`: ép ghi cache ngay lập tức; `clearCache()`: xóa cache để bắt buộc quét lại.
- `DexFinder.saveCache(cacheFile, apkFile, map)` / `DexFinder.loadCache(cacheFile, apkFile)`: API tĩnh dùng thủ công nếu muốn.

---

## 8. Kết hợp trực tiếp với Xposed

Các đối tượng kết quả (`ClassMatch`, `MethodMatch`, `FieldMatch`) hỗ trợ chuyển thẳng sang Java Reflection để hook bằng `XposedBridge`:

```java
DexFinder.MethodMatch m = finder.findMethod(
    DexFinder.methodQuery().returnType("boolean").hasString("is_vip")
);
if (m != null) {
    java.lang.reflect.Method reflectMethod = m.toMethod(lpparam.classLoader);
    XposedBridge.hookMethod(reflectMethod, new XC_MethodHook() {
        @Override
        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
            param.setResult(Boolean.TRUE);
        }
    });
}
```

---

## 9. Hằng số hỗ trợ sẵn

- **Wildcard Opcode**: `DexFinder.ANY_OPCODE` (`-1`) hoặc chuỗi `"*"` / `"?"` / `"any"` khi dùng tên Smali.
- **Chuyển đổi Opcode**: `DexFinder.opcodeOf("const-string")` -> `0x1a`, `DexFinder.opcodeName(0x1a)` -> `"const-string"`.
- **Access Flags**: `ACC_PUBLIC`, `ACC_PRIVATE`, `ACC_PROTECTED`, `ACC_STATIC`, `ACC_FINAL`, `ACC_SYNCHRONIZED`, `ACC_BRIDGE`, `ACC_VARARGS`, `ACC_NATIVE`, `ACC_INTERFACE`, `ACC_ABSTRACT`, `ACC_STRICT`, `ACC_SYNTHETIC`, `ACC_ANNOTATION`, `ACC_ENUM`, `ACC_CONSTRUCTOR`, `ACC_DECLARED_SYNCHRONIZED`.
- **Một số Dalvik Opcode thường dùng với `opcodes(...)`**:
  - `0x0a` `move-result`, `0x0c` `move-result-object`, `0x0e` `return-void`, `0x0f` `return`, `0x11` `return-object`
  - `0x1a` `const-string`, `0x1f` `check-cast`, `0x20` `instance-of`, `0x22` `new-instance`
  - `0x52`–`0x58` `iget*`, `0x59`–`0x5f` `iput*`, `0x60`–`0x66` `sget*`, `0x67`–`0x6d` `sput*`
  - `0x6e` `invoke-virtual`, `0x6f` `invoke-super`, `0x70` `invoke-direct`, `0x71` `invoke-static`, `0x72` `invoke-interface`

---

## Giấy phép

Phát hành theo giấy phép **MIT License** — tự do sử dụng, chỉnh sửa và tích hợp vào project cá nhân hoặc mã nguồn mở.
