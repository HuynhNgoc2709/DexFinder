package de.robv.android.xposed;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.UnsupportedEncodingException;
import java.util.LinkedHashMap;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Standalone multi-DEX static finder for Android Xposed / ReVanced-style signature matching.
 * <p>
 * Pure Java 7 (no lambdas, no external dependencies, works in AIDE, Android Studio, Gradle, and JVM).
 * Supports searching classes, methods, and fields across one or more APK/DEX files by:
 * <ul>
 *     <li>Package, class name, exact/contains/regex, source file name</li>
 *     <li>Direct and recursive inheritance ({@code extends}), direct and transitive {@code implements}, and method {@code override}</li>
 *     <li>Access flags (public, private, static, final, abstract, interface, enum, synchronized, native, constructor)</li>
 *     <li>Class and method annotations (parsed from {@code annotations_directory_item})</li>
 *     <li>String literals (exact, substring, regex, minimum count)</li>
 *     <li>Numeric literals ({@code const/4}, {@code const/16}, {@code const}, {@code const/high16}, {@code const-wide*})</li>
 *     <li>Method invocations (exact, minimum count, ordered invocation sequence)</li>
 *     <li>Field reads/writes ({@code iget*}, {@code iput*}, {@code sget*}, {@code sput*}) and field types/names</li>
 *     <li>Referenced types ({@code new-instance}, {@code check-cast}, {@code instance-of}, {@code const-class}, {@code new-array})</li>
 *     <li>Dalvik opcode sequences (contiguous with {@code -1} wildcard, or ordered subsequence)</li>
 *     <li>Parameter types (exact with {@code "*"} wildcard, contains, count, no-args), return type, instruction count</li>
 *     <li>Reverse-engineering helpers: {@link #findFieldBeforeCast}, {@link #findCallers}, {@link #findSubclasses}, {@link #findImplementations}</li>
 * </ul>
 */
public final class DexFinder implements Closeable {

    /** Wildcard opcode value matching any single instruction in {@link MethodQuery#opcodes(int...)}. */
    public static final int ANY_OPCODE = -1;

    // Standard Dalvik / Java access flags
    public static final int ACC_PUBLIC = 0x0001;
    public static final int ACC_PRIVATE = 0x0002;
    public static final int ACC_PROTECTED = 0x0004;
    public static final int ACC_STATIC = 0x0008;
    public static final int ACC_FINAL = 0x0010;
    public static final int ACC_SYNCHRONIZED = 0x0020;
    public static final int ACC_BRIDGE = 0x0040;
    public static final int ACC_VARARGS = 0x0080;
    public static final int ACC_NATIVE = 0x0100;
    public static final int ACC_INTERFACE = 0x0200;
    public static final int ACC_ABSTRACT = 0x0400;
    public static final int ACC_STRICT = 0x0800;
    public static final int ACC_SYNTHETIC = 0x1000;
    public static final int ACC_ANNOTATION = 0x2000;
    public static final int ACC_ENUM = 0x4000;
    public static final int ACC_CONSTRUCTOR = 0x10000;
    public static final int ACC_DECLARED_SYNCHRONIZED = 0x20000;

    private static final int NO_INDEX = -1;

    private final List<Dex> dexList = new ArrayList<Dex>();
    // Global hierarchy index (DEX descriptor -> superclass descriptor / interface descriptors)
    private final Map<String, String> superMap = new HashMap<String, String>();
    private final Map<String, Set<String>> interfaceMap = new HashMap<String, Set<String>>();
    // Global class descriptor -> ClassRef for fast lookup during override / recursive queries
    private final Map<String, ClassRef> classIndex = new HashMap<String, ClassRef>();
    // Resource table parsed from resources.arsc (type/name -> 0x7fTTEE and reverse)
    private final Map<String, Integer> resNameToId = new HashMap<String, Integer>();
    private final Map<Integer, String> resIdToName = new HashMap<Integer, String>();

    // Automatic APK update check + lazy DEX loading + built-in disk cache
    private File lazyApkFile;
    private File autoCacheFile;
    private boolean dexLoaded;
    private boolean apkUpdated = true;
    private boolean cacheDirty;
    private final Map<String, String> cacheMap = new LinkedHashMap<String, String>();

    private DexFinder() {
    }

    // =========================================================================
    // Factory & Loading APIs
    // =========================================================================

    /** Opens an APK file and parses all {@code classes*.dex} entries inside it. */
    public static DexFinder open(String apkPath) throws IOException {
        DexFinder finder = new DexFinder();
        finder.addApk(apkPath);
        return finder;
    }

    /** Opens an APK file and parses all {@code classes*.dex} entries inside it. */
    public static DexFinder open(File apkFile) throws IOException {
        DexFinder finder = new DexFinder();
        finder.addApk(apkFile);
        return finder;
    }

    /**
     * Opens an APK in lazy auto-cached mode (no DEX parsing happens yet).
     * Automatically checks whether the APK has been updated ({@code path:length:lastModified})
     * compared to {@code cacheFile}:
     * <ul>
     *     <li>If unchanged, cached queries ({@link #findClassCached}, {@link #findMethodCached},
     *         {@link #findFieldCached}, {@link #findBatchCached}) return immediately without reading any DEX.</li>
     *     <li>If updated or a key is missing, DEX files are parsed lazily on demand and the new cache is saved automatically.</li>
     * </ul>
     */
    public static DexFinder openCached(String apkPath, File cacheFile) {
        return openCached(new File(apkPath), cacheFile);
    }

    /** Convenience overload: stores the cache file inside {@code cacheDir} with name {@code cacheName}. */
    public static DexFinder openCached(String apkPath, String cacheDir, String cacheName) {
        return openCached(new File(apkPath), new File(cacheDir, cacheName));
    }

    /** Opens an APK in lazy auto-cached mode with automatic APK-update detection. */
    public static DexFinder openCached(File apkFile, File cacheFile) {
        DexFinder finder = new DexFinder();
        finder.lazyApkFile = apkFile;
        finder.autoCacheFile = cacheFile;
        finder.dexLoaded = false;
        Map<String, String> loaded = loadCache(cacheFile, apkFile);
        if (loaded != null) {
            finder.cacheMap.putAll(loaded);
            finder.apkUpdated = false;
        } else {
            finder.apkUpdated = true;
        }
        return finder;
    }

    /** Returns {@code true} if the APK has been updated since the cache was written (or no valid cache exists). */
    public boolean isApkUpdated() {
        return apkUpdated;
    }

    /** Returns {@code true} if DEX files have been loaded/parsed into memory. */
    public boolean isDexLoaded() {
        return dexLoaded || !dexList.isEmpty();
    }

    /** Returns {@code true} if the given key is already available in the valid APK cache. */
    public boolean hasCachedKey(String key) {
        return !apkUpdated && cacheMap.containsKey(key);
    }

    /** Returns {@code true} if ALL given keys are already available in the valid APK cache. */
    public boolean hasCachedKeys(String... keys) {
        if (apkUpdated || keys == null) return false;
        for (int i = 0; i < keys.length; i++) {
            if (!cacheMap.containsKey(keys[i])) return false;
        }
        return true;
    }

    /** Reads a custom string value from the active cache map (returns {@code null} if absent). */
    public String getCachedValue(String key) {
        return cacheMap.get(key);
    }

    /** Stores a custom key-value entry in the active cache map and marks it dirty for saving. */
    public DexFinder putCachedValue(String key, String value) {
        if (key != null && value != null) {
            cacheMap.put(key, value);
            cacheDirty = true;
        }
        return this;
    }

    /** Writes any pending cache updates to {@code cacheFile} (also called automatically on cached queries and {@link #close()}). */
    public void flushCache() {
        if (cacheDirty && autoCacheFile != null && lazyApkFile != null) {
            try {
                saveCache(autoCacheFile, lazyApkFile, cacheMap);
                cacheDirty = false;
                apkUpdated = false;
            } catch (IOException ignored) {
            }
        }
    }

    /** Clears the in-memory cache and deletes the on-disk cache file if present. */
    public void clearCache() {
        cacheMap.clear();
        cacheDirty = false;
        apkUpdated = true;
        if (autoCacheFile != null && autoCacheFile.exists()) {
            autoCacheFile.delete();
        }
    }

    /** Ensures DEX files from {@code lazyApkFile} are parsed into memory before running any live DEX scan. */
    public void ensureDexLoaded() {
        if (dexLoaded || lazyApkFile == null) return;
        dexLoaded = true;
        try {
            addApk(lazyApkFile);
        } catch (IOException e) {
            dexLoaded = false;
            throw new IllegalStateException("Failed to load DEX from APK: " + lazyApkFile, e);
        }
    }

    /** Creates a {@link DexFinder} from raw DEX bytes (e.g. extracted from memory or zip). */
    public static DexFinder fromDexBytes(byte[] dexBytes) {
        DexFinder finder = new DexFinder();
        finder.addDexBytes(dexBytes);
        return finder;
    }

    /** Creates a {@link DexFinder} from a list of standalone {@code .dex} files. */
    public static DexFinder fromDexFiles(List<File> dexFiles) throws IOException {
        DexFinder finder = new DexFinder();
        for (int i = 0; i < dexFiles.size(); i++) {
            finder.addDexFile(dexFiles.get(i));
        }
        return finder;
    }

    /** Adds all {@code classes*.dex} entries from an APK (supports split APKs). */
    public DexFinder addApk(String apkPath) throws IOException {
        return addApk(new File(apkPath));
    }

    /** Adds all {@code classes*.dex} entries from an APK (supports split APKs). */
    public DexFinder addApk(File apkFile) throws IOException {
        ZipFile zip = new ZipFile(apkFile);
        try {
            for (int n = 1; ; n++) {
                String entryName = "classes" + (n == 1 ? "" : String.valueOf(n)) + ".dex";
                ZipEntry e = zip.getEntry(entryName);
                if (e == null) break;
                long size = e.getSize();
                DataInputStream in = new DataInputStream(zip.getInputStream(e));
                byte[] data;
                try {
                    if (size >= 0 && size <= Integer.MAX_VALUE) {
                        data = new byte[(int) size];
                        in.readFully(data);
                    } else {
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        byte[] buf = new byte[8192];
                        int r;
                        while ((r = in.read(buf)) != -1) {
                            bos.write(buf, 0, r);
                        }
                        data = bos.toByteArray();
                    }
                } finally {
                    in.close();
                }
                addDexBytes(data);
            }
            ZipEntry arsc = zip.getEntry("resources.arsc");
            if (arsc != null) {
                byte[] arscBytes = readZipEntryBytes(zip, arsc);
                parseResourcesArsc(arscBytes);
            }
        } finally {
            zip.close();
        }
        return this;
    }

    private static byte[] readZipEntryBytes(ZipFile zip, ZipEntry e) throws IOException {
        long size = e.getSize();
        DataInputStream in = new DataInputStream(zip.getInputStream(e));
        try {
            if (size >= 0 && size <= Integer.MAX_VALUE) {
                byte[] data = new byte[(int) size];
                in.readFully(data);
                return data;
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int r;
            while ((r = in.read(buf)) != -1) {
                bos.write(buf, 0, r);
            }
            return bos.toByteArray();
        } finally {
            in.close();
        }
    }

    /** Manually loads a {@code resources.arsc} byte buffer for {@link MethodQuery#usesResource}. */
    public DexFinder addResourcesArsc(byte[] arscBytes) {
        if (arscBytes != null && arscBytes.length > 0) {
            parseResourcesArsc(arscBytes);
        }
        return this;
    }

    /** Returns the integer resource ID (e.g. {@code 0x7f080012}) for {@code (type, name)}, or {@code 0} if not found. */
    public int getResourceId(String type, String name) {
        ensureDexLoaded();
        if (type == null || name == null) return 0;
        Integer id = resNameToId.get(type + "/" + name);
        return id != null ? id.intValue() : 0;
    }

    /** Returns {@code "type/name"} for a resource ID, or {@code null} if unknown. */
    public String getResourceName(int resId) {
        ensureDexLoaded();
        return resIdToName.get(Integer.valueOf(resId));
    }

    /** Returns the total number of indexed resource entries from {@code resources.arsc}. */
    public int getResourceCount() {
        ensureDexLoaded();
        return resNameToId.size();
    }

    /** Adds a standalone {@code .dex} file. */
    public DexFinder addDexFile(File dexFile) throws IOException {
        DataInputStream in = new DataInputStream(new FileInputStream(dexFile));
        try {
            byte[] data = new byte[(int) dexFile.length()];
            in.readFully(data);
            addDexBytes(data);
        } finally {
            in.close();
        }
        return this;
    }

    /** Adds raw DEX bytes to this finder and indexes its class hierarchy. */
    public DexFinder addDexBytes(byte[] data) {
        if (data == null || data.length < 0x70) {
            throw new IllegalArgumentException("Invalid DEX data");
        }
        int dexIdx = dexList.size();
        Dex dex = new Dex(dexIdx, data);
        dexList.add(dex);
        dexLoaded = true;
        indexHierarchy(dex);
        return this;
    }

    public int getDexCount() {
        ensureDexLoaded();
        return dexList.size();
    }

    public int getClassCount() {
        ensureDexLoaded();
        return classIndex.size();
    }

    @Override
    public void close() {
        flushCache();
        dexList.clear();
        superMap.clear();
        interfaceMap.clear();
        classIndex.clear();
        resNameToId.clear();
        resIdToName.clear();
        dexLoaded = false;
    }

    private void indexHierarchy(Dex dex) {
        int count = dex.classDefsSize();
        for (int i = 0; i < count; i++) {
            int def = dex.classDefAt(i);
            String desc = dex.type(dex.u4(def));
            int superIdx = dex.u4(def + 8);
            if (superIdx != NO_INDEX) {
                superMap.put(desc, dex.type(superIdx));
            }
            int ifOff = dex.u4(def + 12);
            if (ifOff != 0) {
                int ifCount = dex.u4(ifOff);
                Set<String> ifs = new HashSet<String>(ifCount * 2);
                for (int j = 0; j < ifCount; j++) {
                    ifs.add(dex.type(dex.u2(ifOff + 4 + 2 * j)));
                }
                interfaceMap.put(desc, ifs);
            }
            classIndex.put(desc, new ClassRef(dex, def, desc));
        }
    }

    // =========================================================================
    // Query Builders Entry Points
    // =========================================================================

    public static ClassQuery classQuery() {
        return new ClassQuery();
    }

    public static MethodQuery methodQuery() {
        return new MethodQuery();
    }

    public static FieldQuery fieldQuery() {
        return new FieldQuery();
    }

    public static BatchQuery batchQuery() {
        return new BatchQuery();
    }

    // =========================================================================
    // Search Execution APIs
    // =========================================================================

    public ClassMatch findClass(ClassQuery query) {
        List<ClassMatch> list = findClasses(query, 1);
        return list.isEmpty() ? null : list.get(0);
    }

    public List<ClassMatch> findClasses(ClassQuery query) {
        return findClasses(query, Integer.MAX_VALUE);
    }

    public List<ClassMatch> findClasses(ClassQuery query, int limit) {
        ensureDexLoaded();
        List<ClassMatch> results = new ArrayList<ClassMatch>();
        if (limit <= 0) return results;
        for (int d = 0; d < dexList.size(); d++) {
            Dex dex = dexList.get(d);
            int count = dex.classDefsSize();
            for (int i = 0; i < count; i++) {
                int def = dex.classDefAt(i);
                if (matchesClass(dex, def, query)) {
                    results.add(dex.buildClassMatch(def));
                    if (results.size() >= limit) return results;
                }
            }
        }
        return results;
    }

    public MethodMatch findMethod(MethodQuery query) {
        List<MethodMatch> list = findMethods(query, 1);
        return list.isEmpty() ? null : list.get(0);
    }

    public List<MethodMatch> findMethods(MethodQuery query) {
        return findMethods(query, Integer.MAX_VALUE);
    }

    public List<MethodMatch> findMethods(MethodQuery query, int limit) {
        ensureDexLoaded();
        List<MethodMatch> results = new ArrayList<MethodMatch>();
        if (limit <= 0) return results;
        for (int d = 0; d < dexList.size(); d++) {
            Dex dex = dexList.get(d);
            int count = dex.classDefsSize();
            for (int i = 0; i < count; i++) {
                int def = dex.classDefAt(i);
                String classDesc = dex.type(dex.u4(def));
                if (!matchesMethodClassPreFilter(dex, def, classDesc, query)) continue;
                List<RawMember> methods = dex.readMethods(def, null, null);
                for (int m = 0; m < methods.size(); m++) {
                    RawMember rm = methods.get(m);
                    if (matchesMethod(dex, def, classDesc, rm, query)) {
                        results.add(dex.buildMethodMatch(def, classDesc, rm));
                        if (results.size() >= limit) return results;
                    }
                }
            }
        }
        return results;
    }

    public FieldMatch findField(FieldQuery query) {
        List<FieldMatch> list = findFields(query, 1);
        return list.isEmpty() ? null : list.get(0);
    }

    public List<FieldMatch> findFields(FieldQuery query) {
        return findFields(query, Integer.MAX_VALUE);
    }

    public List<FieldMatch> findFields(FieldQuery query, int limit) {
        ensureDexLoaded();
        List<FieldMatch> results = new ArrayList<FieldMatch>();
        if (limit <= 0) return results;
        for (int d = 0; d < dexList.size(); d++) {
            Dex dex = dexList.get(d);
            int count = dex.classDefsSize();
            for (int i = 0; i < count; i++) {
                int def = dex.classDefAt(i);
                String classDesc = dex.type(dex.u4(def));
                String javaName = toJavaName(classDesc);
                if (query.classDescEquals != null && !query.classDescEquals.equals(classDesc)) continue;
                if (isExcludedPackage(javaName, query.excludedPackages)) continue;
                if (query.classQuery != null && !matchesClass(dex, def, query.classQuery)) continue;

                List<RawField> staticFields = new ArrayList<RawField>();
                List<RawField> instanceFields = new ArrayList<RawField>();
                dex.readMethods(def, staticFields, instanceFields);

                boolean needFieldAnnDetails = !query.annotationValues.isEmpty() || query.genericSigContains != null;
                Map<Integer, Set<String>> fieldAnnMap = null;
                Map<Integer, Map<String, Map<String, String>>> fieldAnnValMap = null;
                if (needFieldAnnDetails) {
                    fieldAnnValMap = dex.readFieldAnnotationValues(def);
                    fieldAnnMap = extractAnnTypeMap(fieldAnnValMap);
                } else if (!query.requiredAnnotations.isEmpty()) {
                    fieldAnnMap = dex.readFieldAnnotations(def);
                }

                List<Object> staticVals = (query.hasInitialValue) ? dex.readStaticValues(def) : null;

                for (int pass = 0; pass < 2; pass++) {
                    if (query.isStatic != null && query.isStatic.booleanValue() != (pass == 0)) continue;
                    List<RawField> list = pass == 0 ? staticFields : instanceFields;
                    for (int f = 0; f < list.size(); f++) {
                        RawField rf = list.get(f);
                        Object initVal = (pass == 0 && staticVals != null && f < staticVals.size()) ? staticVals.get(f) : null;
                        if (matchesField(dex, rf, fieldAnnMap, fieldAnnValMap, pass == 0, initVal, query)) {
                            results.add(dex.buildFieldMatch(classDesc, rf, pass == 0,
                                    fieldAnnMap != null ? fieldAnnMap.get(rf.index) : null));
                            if (results.size() >= limit) return results;
                        }
                    }
                }
            }
        }
        return results;
    }

    // =========================================================================
    // Reverse-Engineering Convenience Helpers
    // =========================================================================

    /** Finds all subclasses (direct and transitive) of the given class name or descriptor. */
    public List<String> findSubclasses(String superClassOrDesc) {
        ensureDexLoaded();
        String target = toDescriptor(superClassOrDesc);
        List<String> out = new ArrayList<String>();
        for (String desc : classIndex.keySet()) {
            if (!desc.equals(target) && isSubclassOf(desc, target, true)) {
                out.add(toJavaName(desc));
            }
        }
        Collections.sort(out);
        return out;
    }

    /** Finds all classes implementing the given interface (direct or via superclasses/sub-interfaces). */
    public List<String> findImplementations(String interfaceOrDesc) {
        ensureDexLoaded();
        String target = toDescriptor(interfaceOrDesc);
        List<String> out = new ArrayList<String>();
        for (String desc : classIndex.keySet()) {
            if (!desc.equals(target) && implementsInterface(desc, target, true)) {
                out.add(toJavaName(desc));
            }
        }
        Collections.sort(out);
        return out;
    }

    /** Finds all methods across all loaded DEX files that invoke the given method signature/name. */
    public List<MethodMatch> findCallers(String targetMethod) {
        return findMethods(methodQuery().callsMethod(targetMethod));
    }

    /**
     * Heuristic from the original SpeedBubble DexFinder:
     * inside a method, finds the field most frequently read ({@code iget-object} / {@code sget-object})
     * before a {@code check-cast} to any descriptor in {@code targetCastTypes}.
     *
     * @param ownerDesc       DEX descriptor or Java name of the declaring class (optional, null to accept any).
     * @param targetCastTypes Java names or DEX descriptors of the cast target classes.
     * @return The best-matching field name, or {@code null} if none found.
     */
    public String findFieldBeforeCast(MethodMatch method, String ownerDesc, Set<String> targetCastTypes) {
        if (method == null || targetCastTypes == null || targetCastTypes.isEmpty()) return null;
        if (method.dexIndex < 0 || method.dexIndex >= dexList.size()) return null;
        Dex dex = dexList.get(method.dexIndex);
        if (method.codeOffset == 0) return null;

        String normOwner = ownerDesc != null ? toDescriptor(ownerDesc) : null;
        Set<String> normTargets = new HashSet<String>(targetCastTypes.size() * 2);
        for (String t : targetCastTypes) {
            normTargets.add(toDescriptor(t));
        }

        Map<Integer, Integer> votes = new HashMap<Integer, Integer>();
        int lastField = -1;
        List<Integer> insns = dex.instructions(method.codeOffset);
        for (int i = 0; i < insns.size(); i++) {
            int p = insns.get(i);
            int op = dex.b[p] & 255;
            if (op == 0x54 || op == 0x62) { // iget-object / sget-object
                int f = dex.u2(p + 2);
                String fOwner = dex.fieldOwner(f);
                String fType = dex.fieldType(f);
                if ((normOwner == null || fOwner.equals(normOwner))
                        && fType.startsWith("L")) {
                    lastField = f;
                }
            } else if (op == 0x1f && lastField >= 0) { // check-cast
                String castType = dex.type(dex.u2(p + 2));
                if (normTargets.contains(castType)) {
                    Integer cur = votes.get(lastField);
                    votes.put(lastField, cur == null ? 1 : cur + 1);
                }
            }
        }

        int bestField = -1;
        int bestVotes = 0;
        for (Map.Entry<Integer, Integer> entry : votes.entrySet()) {
            if (entry.getValue() > bestVotes) {
                bestVotes = entry.getValue();
                bestField = entry.getKey();
            }
        }
        return bestField >= 0 ? dex.fieldName(bestField) : null;
    }

    /**
     * Collects all class descriptors that implement a given interface across all DEXes
     * (useful as input to {@link #findFieldBeforeCast}).
     */
    public Set<String> collectImplementorDescriptors(String interfaceOrDesc) {
        ensureDexLoaded();
        String target = toDescriptor(interfaceOrDesc);
        Set<String> out = new HashSet<String>();
        for (String desc : classIndex.keySet()) {
            if (implementsInterface(desc, target, true)) {
                out.add(desc);
            }
        }
        return out;
    }

    /** Finds all methods across all DEXes that read the given field (name, type, or {@code Lowner;->name:Ltype;}). */
    public List<MethodMatch> findFieldReaders(String fieldTarget) {
        return findMethods(methodQuery().readsField(fieldTarget));
    }

    /** Finds all methods across all DEXes that write the given field (name, type, or {@code Lowner;->name:Ltype;}). */
    public List<MethodMatch> findFieldWriters(String fieldTarget) {
        return findMethods(methodQuery().writesField(fieldTarget));
    }

    /** Finds all methods across all DEXes referencing the given string (exact or substring). */
    public List<MethodMatch> findStringUsages(String text, boolean exact) {
        MethodQuery q = methodQuery();
        if (exact) q.hasString(text);
        else q.hasStringContains(text);
        return findMethods(q);
    }

    /** Finds all methods across all DEXes referencing the given type (new-instance, check-cast, instance-of, const-class, new-array). */
    public List<MethodMatch> findTypeUsages(String typeNameOrDesc) {
        return findMethods(methodQuery().usesType(typeNameOrDesc));
    }

    /** Finds all methods across all DEXes that instantiate ({@code new-instance}) the given class. */
    public List<MethodMatch> findInstancesOf(String classNameOrDesc) {
        return findMethods(methodQuery().createsInstance(classNameOrDesc));
    }

    /** Returns the list of method signatures invoked by the given {@link MethodMatch}. */
    public List<String> findMethodCallees(MethodMatch method) {
        if (method == null || method.calledMethods == null) return Collections.emptyList();
        return new ArrayList<String>(method.calledMethods);
    }

    /**
     * Executes multiple named class, method, and field queries in a single pass across all loaded DEX files.
     * Much faster than invoking {@link #findClass}/{@link #findMethod} separately on large multi-DEX APKs.
     */
    public BatchResult findBatch(BatchQuery batch) {
        ensureDexLoaded();
        BatchResult result = new BatchResult();
        if (batch == null) return result;
        for (String key : batch.classQueries.keySet()) {
            result.classes.put(key, new ArrayList<ClassMatch>());
        }
        for (String key : batch.methodQueries.keySet()) {
            result.methods.put(key, new ArrayList<MethodMatch>());
        }
        for (String key : batch.fieldQueries.keySet()) {
            result.fields.put(key, new ArrayList<FieldMatch>());
        }

        boolean hasClassQ = !batch.classQueries.isEmpty();
        boolean hasMethodQ = !batch.methodQueries.isEmpty();
        boolean hasFieldQ = !batch.fieldQueries.isEmpty();

        for (int d = 0; d < dexList.size(); d++) {
            Dex dex = dexList.get(d);
            int count = dex.classDefsSize();
            for (int i = 0; i < count; i++) {
                int def = dex.classDefAt(i);
                String classDesc = dex.type(dex.u4(def));
                String javaName = toJavaName(classDesc);

                if (hasClassQ) {
                    for (Map.Entry<String, ClassQuery> entry : batch.classQueries.entrySet()) {
                        String key = entry.getKey();
                        List<ClassMatch> bucket = result.classes.get(key);
                        int lim = batch.limits.containsKey("C:" + key) ? batch.limits.get("C:" + key).intValue() : Integer.MAX_VALUE;
                        if (bucket.size() >= lim) continue;
                        if (matchesClass(dex, def, entry.getValue())) {
                            bucket.add(dex.buildClassMatch(def));
                        }
                    }
                }

                List<RawMember> cachedMethods = null;
                List<RawField> cachedStaticFields = null;
                List<RawField> cachedInstanceFields = null;

                if (hasMethodQ) {
                    for (Map.Entry<String, MethodQuery> entry : batch.methodQueries.entrySet()) {
                        String key = entry.getKey();
                        List<MethodMatch> bucket = result.methods.get(key);
                        int lim = batch.limits.containsKey("M:" + key) ? batch.limits.get("M:" + key).intValue() : Integer.MAX_VALUE;
                        if (bucket.size() >= lim) continue;
                        MethodQuery mq = entry.getValue();
                        if (!matchesMethodClassPreFilter(dex, def, classDesc, mq)) continue;
                        if (cachedMethods == null) {
                            cachedStaticFields = hasFieldQ ? new ArrayList<RawField>() : null;
                            cachedInstanceFields = hasFieldQ ? new ArrayList<RawField>() : null;
                            cachedMethods = dex.readMethods(def, cachedStaticFields, cachedInstanceFields);
                        }
                        for (int m = 0; m < cachedMethods.size(); m++) {
                            RawMember rm = cachedMethods.get(m);
                            if (matchesMethod(dex, def, classDesc, rm, mq)) {
                                bucket.add(dex.buildMethodMatch(def, classDesc, rm));
                                if (bucket.size() >= lim) break;
                            }
                        }
                    }
                }

                if (hasFieldQ) {
                    for (Map.Entry<String, FieldQuery> entry : batch.fieldQueries.entrySet()) {
                        String key = entry.getKey();
                        List<FieldMatch> bucket = result.fields.get(key);
                        int lim = batch.limits.containsKey("F:" + key) ? batch.limits.get("F:" + key).intValue() : Integer.MAX_VALUE;
                        if (bucket.size() >= lim) continue;
                        FieldQuery fq = entry.getValue();
                        if (fq.classDescEquals != null && !fq.classDescEquals.equals(classDesc)) continue;
                        if (isExcludedPackage(javaName, fq.excludedPackages)) continue;
                        if (fq.classQuery != null && !matchesClass(dex, def, fq.classQuery)) continue;

                        if (cachedStaticFields == null || cachedInstanceFields == null) {
                            cachedStaticFields = new ArrayList<RawField>();
                            cachedInstanceFields = new ArrayList<RawField>();
                            cachedMethods = dex.readMethods(def, cachedStaticFields, cachedInstanceFields);
                        }

                        boolean needFieldAnnDetails = !fq.annotationValues.isEmpty() || fq.genericSigContains != null;
                        Map<Integer, Set<String>> fieldAnnMap = null;
                        Map<Integer, Map<String, Map<String, String>>> fieldAnnValMap = null;
                        if (needFieldAnnDetails) {
                            fieldAnnValMap = dex.readFieldAnnotationValues(def);
                            fieldAnnMap = extractAnnTypeMap(fieldAnnValMap);
                        } else if (!fq.requiredAnnotations.isEmpty()) {
                            fieldAnnMap = dex.readFieldAnnotations(def);
                        }
                        List<Object> staticVals = fq.hasInitialValue ? dex.readStaticValues(def) : null;

                        for (int pass = 0; pass < 2; pass++) {
                            if (fq.isStatic != null && fq.isStatic.booleanValue() != (pass == 0)) continue;
                            List<RawField> list = pass == 0 ? cachedStaticFields : cachedInstanceFields;
                            for (int f = 0; f < list.size(); f++) {
                                RawField rf = list.get(f);
                                Object initVal = (pass == 0 && staticVals != null && f < staticVals.size()) ? staticVals.get(f) : null;
                                if (matchesField(dex, rf, fieldAnnMap, fieldAnnValMap, pass == 0, initVal, fq)) {
                                    bucket.add(dex.buildFieldMatch(classDesc, rf, pass == 0,
                                            fieldAnnMap != null ? fieldAnnMap.get(rf.index) : null));
                                    if (bucket.size() >= lim) break;
                                }
                            }
                            if (bucket.size() >= lim) break;
                        }
                    }
                }
            }
        }
        return result;
    }

    // =========================================================================
    // Persistent Disk Cache Helpers (APK Stamp-Validated)
    // =========================================================================

    /**
     * Saves resolved class/method/field mappings to a lightweight UTF-8 cache file stamped with
     * the APK's {@code length} and {@code lastModified} timestamp so subsequent launches skip DEX scanning.
     */
    public static void saveCache(File cacheFile, File apkFile, Map<String, String> entries) throws IOException {
        File parent = cacheFile.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        String stamp = buildApkStamp(apkFile);
        BufferedWriter w = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(cacheFile), "UTF-8"));
        try {
            w.write("#DexFinderCache v1\n");
            w.write("__STAMP__=" + stamp + "\n");
            if (entries != null) {
                for (Map.Entry<String, String> e : entries.entrySet()) {
                    String k = escapeCache(e.getKey());
                    String v = escapeCache(e.getValue() == null ? "" : e.getValue());
                    w.write(k + "=" + v + "\n");
                }
            }
        } finally {
            w.close();
        }
    }

    /**
     * Loads a previously saved cache file if and only if the APK stamp ({@code length:lastModified})
     * still matches {@code apkFile}; returns {@code null} on cache miss or APK update.
     */
    public static Map<String, String> loadCache(File cacheFile, File apkFile) {
        if (cacheFile == null || !cacheFile.isFile()) return null;
        String expectedStamp = buildApkStamp(apkFile);
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(new FileInputStream(cacheFile), "UTF-8"));
            Map<String, String> out = new LinkedHashMap<String, String>();
            String foundStamp = null;
            String line;
            while ((line = r.readLine()) != null) {
                if (line.length() == 0 || line.charAt(0) == '#') continue;
                int eq = findUnescapedEquals(line);
                if (eq <= 0) continue;
                String k = unescapeCache(line.substring(0, eq));
                String v = unescapeCache(line.substring(eq + 1));
                if ("__STAMP__".equals(k)) {
                    foundStamp = v;
                } else {
                    out.put(k, v);
                }
            }
            if (!expectedStamp.equals(foundStamp)) return null;
            return out;
        } catch (IOException ignored) {
            return null;
        } finally {
            if (r != null) {
                try { r.close(); } catch (IOException ignored) {}
            }
        }
    }

    private static int findUnescapedEquals(String line) {
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == '=') {
                return i;
            }
        }
        return -1;
    }

    /**
     * Finds a class using automatic APK-update-aware cache.
     * If the APK has not been updated and {@code cacheKey} exists in cache, returns immediately with zero DEX scanning.
     * Otherwise lazily parses DEX, executes {@code query}, stores the result in cache, and saves to disk.
     */
    public CachedClass findClassCached(String cacheKey, ClassQuery query) {
        String fullKey = "C:" + cacheKey;
        if (!apkUpdated && cacheMap.containsKey(fullKey)) {
            CachedClass cached = CachedClass.deserialize(cacheMap.get(fullKey));
            if (cached != null) return cached;
        }
        ClassMatch match = findClass(query);
        if (match == null) return null;
        CachedClass out = new CachedClass(match.className, match.descriptor, match.superClass, false);
        cacheMap.put(fullKey, out.serialize());
        cacheDirty = true;
        flushCache();
        return out;
    }

    /**
     * Finds a method using automatic APK-update-aware cache.
     * Returns immediately without DEX scanning if the APK has not changed and {@code cacheKey} is cached.
     */
    public CachedMethod findMethodCached(String cacheKey, MethodQuery query) {
        String fullKey = "M:" + cacheKey;
        if (!apkUpdated && cacheMap.containsKey(fullKey)) {
            CachedMethod cached = CachedMethod.deserialize(cacheMap.get(fullKey));
            if (cached != null) return cached;
        }
        MethodMatch match = findMethod(query);
        if (match == null) return null;
        CachedMethod out = new CachedMethod(match.className, match.methodName, match.descriptor,
                match.returnType, match.paramTypes, false);
        cacheMap.put(fullKey, out.serialize());
        cacheDirty = true;
        flushCache();
        return out;
    }

    /**
     * Finds a field using automatic APK-update-aware cache.
     * Returns immediately without DEX scanning if the APK has not changed and {@code cacheKey} is cached.
     */
    public CachedField findFieldCached(String cacheKey, FieldQuery query) {
        String fullKey = "F:" + cacheKey;
        if (!apkUpdated && cacheMap.containsKey(fullKey)) {
            CachedField cached = CachedField.deserialize(cacheMap.get(fullKey));
            if (cached != null) return cached;
        }
        FieldMatch match = findField(query);
        if (match == null) return null;
        CachedField out = new CachedField(match.className, match.fieldName, match.type, match.descriptor, false);
        cacheMap.put(fullKey, out.serialize());
        cacheDirty = true;
        flushCache();
        return out;
    }

    /**
     * Executes a {@link BatchQuery} with automatic APK-update-aware caching.
     * <ul>
     *     <li>If the APK has NOT been updated and ALL keys in {@code batch} are already cached,
     *         returns immediately with zero DEX parsing ({@link CachedBatchResult#wasFromCache()} == {@code true}).</li>
     *     <li>Otherwise lazily loads DEX, runs a single-pass {@link #findBatch(BatchQuery)},
     *         caches every found result, and saves the cache file automatically.</li>
     * </ul>
     */
    public CachedBatchResult findBatchCached(BatchQuery batch) {
        CachedBatchResult out = new CachedBatchResult();
        if (batch == null) return out;

        if (!apkUpdated) {
            boolean allPresent = true;
            for (String key : batch.classQueries.keySet()) {
                if (!cacheMap.containsKey("C:" + key)) { allPresent = false; break; }
            }
            if (allPresent) {
                for (String key : batch.methodQueries.keySet()) {
                    if (!cacheMap.containsKey("M:" + key)) { allPresent = false; break; }
                }
            }
            if (allPresent) {
                for (String key : batch.fieldQueries.keySet()) {
                    if (!cacheMap.containsKey("F:" + key)) { allPresent = false; break; }
                }
            }
            if (allPresent) {
                for (String key : batch.classQueries.keySet()) {
                    CachedClass cc = CachedClass.deserialize(cacheMap.get("C:" + key));
                    if (cc != null) out.classes.put(key, cc);
                }
                for (String key : batch.methodQueries.keySet()) {
                    CachedMethod cm = CachedMethod.deserialize(cacheMap.get("M:" + key));
                    if (cm != null) out.methods.put(key, cm);
                }
                for (String key : batch.fieldQueries.keySet()) {
                    CachedField cf = CachedField.deserialize(cacheMap.get("F:" + key));
                    if (cf != null) out.fields.put(key, cf);
                }
                out.fromCache = true;
                return out;
            }
        }

        // Cache miss or APK updated -> perform single-pass live DEX scan
        BatchResult live = findBatch(batch);
        for (String key : batch.classQueries.keySet()) {
            ClassMatch m = live.getClass(key);
            if (m != null) {
                CachedClass cc = new CachedClass(m.className, m.descriptor, m.superClass, false);
                out.classes.put(key, cc);
                cacheMap.put("C:" + key, cc.serialize());
                cacheDirty = true;
            }
        }
        for (String key : batch.methodQueries.keySet()) {
            MethodMatch m = live.getMethod(key);
            if (m != null) {
                CachedMethod cm = new CachedMethod(m.className, m.methodName, m.descriptor,
                        m.returnType, m.paramTypes, false);
                out.methods.put(key, cm);
                cacheMap.put("M:" + key, cm.serialize());
                cacheDirty = true;
            }
        }
        for (String key : batch.fieldQueries.keySet()) {
            FieldMatch m = live.getField(key);
            if (m != null) {
                CachedField cf = new CachedField(m.className, m.fieldName, m.type, m.descriptor, false);
                out.fields.put(key, cf);
                cacheMap.put("F:" + key, cf.serialize());
                cacheDirty = true;
            }
        }
        flushCache();
        out.fromCache = false;
        return out;
    }

    private static String buildApkStamp(File apkFile) {
        if (apkFile == null || !apkFile.exists()) return "0:0:0";
        return apkFile.getAbsolutePath() + ":" + apkFile.length() + ":" + apkFile.lastModified();
    }

    private static String escapeCache(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("=", "\\=");
    }

    private static String unescapeCache(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                if (n == 'n') sb.append('\n');
                else if (n == 'r') sb.append('\r');
                else sb.append(n);
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    // =========================================================================
    // Hierarchy Helpers
    // =========================================================================

    private boolean isSubclassOf(String classDesc, String superDesc, boolean recursive) {
        String cur = superMap.get(classDesc);
        if (!recursive) {
            return superDesc.equals(cur);
        }
        Set<String> visited = new HashSet<String>();
        while (cur != null && visited.add(cur)) {
            if (superDesc.equals(cur)) return true;
            cur = superMap.get(cur);
        }
        return false;
    }

    private boolean implementsInterface(String classDesc, String targetIfDesc, boolean recursive) {
        if (!recursive) {
            Set<String> ifs = interfaceMap.get(classDesc);
            return ifs != null && ifs.contains(targetIfDesc);
        }
        List<String> queue = new ArrayList<String>();
        Set<String> visited = new HashSet<String>();
        queue.add(classDesc);
        visited.add(classDesc);
        for (int i = 0; i < queue.size(); i++) {
            String cur = queue.get(i);
            Set<String> ifs = interfaceMap.get(cur);
            if (ifs != null) {
                if (ifs.contains(targetIfDesc)) return true;
                for (String itf : ifs) {
                    if (visited.add(itf)) queue.add(itf);
                }
            }
            String sup = superMap.get(cur);
            if (sup != null && visited.add(sup)) {
                queue.add(sup);
            }
        }
        return false;
    }

    private boolean isAssignableOrOverrides(String classDesc, String targetOwnerDesc) {
        if (targetOwnerDesc.equals(classDesc)) return true;
        return isSubclassOf(classDesc, targetOwnerDesc, true)
                || implementsInterface(classDesc, targetOwnerDesc, true);
    }

    // =========================================================================
    // Matching Logic
    // =========================================================================

    private boolean matchesClass(Dex dex, int def, ClassQuery q) {
        String desc = dex.type(dex.u4(def));
        String javaName = toJavaName(desc);
        int flags = dex.u4(def + 4);

        if (q.requiredFlags != 0 && (flags & q.requiredFlags) != q.requiredFlags) return false;
        if (q.forbiddenFlags != 0 && (flags & q.forbiddenFlags) != 0) return false;

        if (q.packagePrefix != null && !javaName.startsWith(q.packagePrefix)) return false;
        if (isExcludedPackage(javaName, q.excludedPackages)) return false;
        if (q.nameEquals != null && !javaName.equals(q.nameEquals) && !desc.equals(q.nameEquals)) return false;
        if (q.nameContains != null && !javaName.contains(q.nameContains)) return false;
        if (q.namePattern != null && !q.namePattern.matcher(javaName).matches()) return false;

        if (q.sourceFile != null) {
            int sfIdx = dex.u4(def + 16);
            if (sfIdx == NO_INDEX || !q.sourceFile.equals(dex.string(sfIdx))) return false;
        }

        if (q.directSuperDesc != null) {
            if (!isSubclassOf(desc, q.directSuperDesc, false)) return false;
        }
        if (q.recursiveSuperDesc != null) {
            if (!isSubclassOf(desc, q.recursiveSuperDesc, true)) return false;
        }
        for (int i = 0; i < q.requiredInterfaces.size(); i++) {
            String itf = q.requiredInterfaces.get(i);
            if (!implementsInterface(desc, itf, q.recursiveInterfaces)) return false;
        }
        if (q.forbiddenSuperDesc != null) {
            if (isSubclassOf(desc, q.forbiddenSuperDesc, true)) return false;
        }
        for (int i = 0; i < q.forbiddenInterfaces.size(); i++) {
            if (implementsInterface(desc, q.forbiddenInterfaces.get(i), true)) return false;
        }

        boolean needClassAnnVals = !q.annotationValues.isEmpty() || q.genericSigContains != null;
        if (needClassAnnVals) {
            Map<String, Map<String, String>> annVals = dex.readClassAnnotationValues(def);
            for (int i = 0; i < q.requiredAnnotations.size(); i++) {
                if (!annVals.containsKey(q.requiredAnnotations.get(i))) return false;
            }
            if (!matchesAnnotationValues(annVals, q.annotationValues)) return false;
            if (q.genericSigContains != null && !matchesGenericSignature(annVals, q.genericSigContains)) return false;
        } else if (!q.requiredAnnotations.isEmpty()) {
            Set<String> classAnns = dex.readClassAnnotations(def);
            for (int i = 0; i < q.requiredAnnotations.size(); i++) {
                if (!classAnns.contains(q.requiredAnnotations.get(i))) return false;
            }
        }

        if (!q.requiredStaticFieldValues.isEmpty()) {
            List<Object> staticVals = dex.readStaticValues(def);
            for (int i = 0; i < q.requiredStaticFieldValues.size(); i++) {
                if (!containsStaticValue(staticVals, q.requiredStaticFieldValues.get(i))) return false;
            }
        }

        boolean needFields = q.minFields >= 0 || q.maxFields >= 0
                || !q.fieldTypes.isEmpty() || !q.staticFieldTypes.isEmpty()
                || !q.instanceFieldTypes.isEmpty() || !q.fieldNames.isEmpty();
        boolean needMethods = q.minMethods >= 0 || q.maxMethods >= 0
                || !q.requiredStrings.isEmpty() || !q.requiredSubstrings.isEmpty()
                || !q.forbiddenStrings.isEmpty() || !q.anyStrings.isEmpty()
                || q.stringPattern != null || !q.requiredCalls.isEmpty()
                || !q.anyCalls.isEmpty()
                || !q.requiredTypes.isEmpty() || !q.methodSubQueries.isEmpty();

        if (!needFields && !needMethods) return true;

        List<RawField> staticFields = needFields ? new ArrayList<RawField>() : null;
        List<RawField> instanceFields = needFields ? new ArrayList<RawField>() : null;
        List<RawMember> methods = dex.readMethods(def, staticFields, instanceFields);

        if (needFields) {
            int totalFields = staticFields.size() + instanceFields.size();
            if (q.minFields >= 0 && totalFields < q.minFields) return false;
            if (q.maxFields >= 0 && totalFields > q.maxFields) return false;

            if (!q.staticFieldTypes.isEmpty()) {
                Set<String> sTypes = collectFieldTypes(dex, staticFields);
                if (!sTypes.containsAll(q.staticFieldTypes)) return false;
            }
            if (!q.instanceFieldTypes.isEmpty()) {
                Set<String> iTypes = collectFieldTypes(dex, instanceFields);
                if (!iTypes.containsAll(q.instanceFieldTypes)) return false;
            }
            if (!q.fieldTypes.isEmpty()) {
                Set<String> allTypes = collectFieldTypes(dex, staticFields);
                allTypes.addAll(collectFieldTypes(dex, instanceFields));
                if (!allTypes.containsAll(q.fieldTypes)) return false;
            }
            if (!q.fieldNames.isEmpty()) {
                Set<String> allNames = new HashSet<String>();
                for (int i = 0; i < staticFields.size(); i++) allNames.add(dex.fieldName(staticFields.get(i).index));
                for (int i = 0; i < instanceFields.size(); i++) allNames.add(dex.fieldName(instanceFields.get(i).index));
                if (!allNames.containsAll(q.fieldNames)) return false;
            }
        }

        if (q.minMethods >= 0 && methods.size() < q.minMethods) return false;
        if (q.maxMethods >= 0 && methods.size() > q.maxMethods) return false;

        boolean needClassStrings = !q.requiredStrings.isEmpty() || !q.requiredSubstrings.isEmpty()
                || !q.forbiddenStrings.isEmpty() || !q.anyStrings.isEmpty() || q.stringPattern != null;
        boolean needClassCalls = !q.requiredCalls.isEmpty() || !q.anyCalls.isEmpty();
        boolean needClassCodeScan = needClassStrings || needClassCalls || !q.requiredTypes.isEmpty();
        if (needClassCodeScan) {
            Set<String> foundStrings = needClassStrings ? new HashSet<String>() : null;
            Set<String> foundCalls = needClassCalls ? new HashSet<String>() : null;
            Set<String> foundTypes = !q.requiredTypes.isEmpty() ? new HashSet<String>() : null;

            for (int i = 0; i < methods.size(); i++) {
                RawMember rm = methods.get(i);
                if (rm.code == 0) continue;
                dex.collectCodeTraits(rm.code, foundStrings, foundCalls, null, null, null, foundTypes, null, null, null, null);
            }

            if (!q.requiredStrings.isEmpty()) {
                if (!foundStrings.containsAll(q.requiredStrings)) return false;
            }
            if (!q.forbiddenStrings.isEmpty()) {
                for (int i = 0; i < q.forbiddenStrings.size(); i++) {
                    if (foundStrings.contains(q.forbiddenStrings.get(i))) return false;
                }
            }
            if (!q.anyStrings.isEmpty()) {
                boolean anyHit = false;
                for (int i = 0; i < q.anyStrings.size(); i++) {
                    if (foundStrings.contains(q.anyStrings.get(i))) { anyHit = true; break; }
                }
                if (!anyHit) return false;
            }
            if (!q.requiredSubstrings.isEmpty()) {
                for (int i = 0; i < q.requiredSubstrings.size(); i++) {
                    String sub = q.requiredSubstrings.get(i);
                    if (!anyContains(foundStrings, sub)) return false;
                }
            }
            if (q.stringPattern != null && !anyMatches(foundStrings, q.stringPattern)) return false;
            if (!q.requiredCalls.isEmpty()) {
                for (int i = 0; i < q.requiredCalls.size(); i++) {
                    if (!anyCallMatches(foundCalls, q.requiredCalls.get(i))) return false;
                }
            }
            if (!q.anyCalls.isEmpty()) {
                boolean anyHit = false;
                for (int i = 0; i < q.anyCalls.size(); i++) {
                    if (anyCallMatches(foundCalls, q.anyCalls.get(i))) { anyHit = true; break; }
                }
                if (!anyHit) return false;
            }
            if (!q.requiredTypes.isEmpty()) {
                if (!foundTypes.containsAll(q.requiredTypes)) return false;
            }
        }

        if (!q.methodSubQueries.isEmpty()) {
            for (int sq = 0; sq < q.methodSubQueries.size(); sq++) {
                MethodQuery sub = q.methodSubQueries.get(sq);
                boolean matched = false;
                for (int m = 0; m < methods.size(); m++) {
                    if (matchesMethod(dex, def, desc, methods.get(m), sub)) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return false;
            }
        }

        return true;
    }

    private boolean matchesMethodClassPreFilter(Dex dex, int def, String classDesc, MethodQuery q) {
        String javaName = toJavaName(classDesc);
        if (q.inClassDesc != null && !q.inClassDesc.equals(classDesc)) return false;
        if (q.inPackagePrefix != null && !javaName.startsWith(q.inPackagePrefix)) return false;
        if (isExcludedPackage(javaName, q.excludedPackages)) return false;
        if (q.overrideOwnerDesc != null) {
            if (!isAssignableOrOverrides(classDesc, q.overrideOwnerDesc)) return false;
        }
        if (q.ownerClassQuery != null && !matchesClass(dex, def, q.ownerClassQuery)) return false;
        return true;
    }

    private boolean matchesMethod(Dex dex, int def, String classDesc, RawMember rm, MethodQuery q) {
        int flags = rm.accessFlags;
        if (q.requiredFlags != 0 && (flags & q.requiredFlags) != q.requiredFlags) return false;
        if (q.forbiddenFlags != 0 && (flags & q.forbiddenFlags) != 0) return false;

        String name = dex.methodName(rm.index);
        if (q.isConstructor != null) {
            boolean isCtor = "<init>".equals(name);
            if (q.isConstructor.booleanValue() != isCtor) return false;
        }
        if (q.isStaticInit != null) {
            boolean isClinit = "<clinit>".equals(name);
            if (q.isStaticInit.booleanValue() != isClinit) return false;
        }
        if (q.nameEquals != null && !q.nameEquals.equals(name)) return false;
        if (q.nameContains != null && !name.contains(q.nameContains)) return false;
        if (q.namePattern != null && !q.namePattern.matcher(name).matches()) return false;

        if (q.overrideOwnerDesc != null) {
            if (q.overrideMethodName != null && !q.overrideMethodName.equals(name)) return false;
            if (!isAssignableOrOverrides(classDesc, q.overrideOwnerDesc)) return false;
        }

        if (q.returnTypeDesc != null) {
            String rt = dex.returnType(rm.index);
            if (!q.returnTypeDesc.equals(rt)) return false;
        }

        if (q.exactParams != null || !q.containParams.isEmpty() || q.minParams >= 0 || q.maxParams >= 0) {
            List<String> params = dex.paramTypes(rm.index);
            if (q.minParams >= 0 && params.size() < q.minParams) return false;
            if (q.maxParams >= 0 && params.size() > q.maxParams) return false;
            if (q.exactParams != null) {
                if (params.size() != q.exactParams.length) return false;
                for (int i = 0; i < params.size(); i++) {
                    if (!"*".equals(q.exactParams[i]) && !q.exactParams[i].equals(params.get(i))) {
                        return false;
                    }
                }
            }
            if (!q.containParams.isEmpty() && !params.containsAll(q.containParams)) return false;
        }

        if (q.overrideParams != null) {
            List<String> params = dex.paramTypes(rm.index);
            if (params.size() != q.overrideParams.length) return false;
            for (int i = 0; i < params.size(); i++) {
                if (!"*".equals(q.overrideParams[i]) && !q.overrideParams[i].equals(params.get(i))) {
                    return false;
                }
            }
        }

        boolean needMethodAnnVals = !q.annotationValues.isEmpty() || q.genericSigContains != null;
        if (needMethodAnnVals) {
            Map<String, Map<String, String>> annVals = dex.readMethodAnnotationValues(def, rm.index);
            for (int i = 0; i < q.requiredAnnotations.size(); i++) {
                if (!annVals.containsKey(q.requiredAnnotations.get(i))) return false;
            }
            if (!matchesAnnotationValues(annVals, q.annotationValues)) return false;
            if (q.genericSigContains != null && !matchesGenericSignature(annVals, q.genericSigContains)) return false;
        } else if (!q.requiredAnnotations.isEmpty()) {
            Set<String> anns = dex.readMethodAnnotations(def, rm.index);
            for (int i = 0; i < q.requiredAnnotations.size(); i++) {
                if (!anns.contains(q.requiredAnnotations.get(i))) return false;
            }
        }

        if (!q.requiredParamAnnotations.isEmpty()) {
            Set<String> pAnns = dex.readMethodParamAnnotations(def, rm.index);
            for (int i = 0; i < q.requiredParamAnnotations.size(); i++) {
                if (!pAnns.contains(q.requiredParamAnnotations.get(i))) return false;
            }
        }

        // Resolve named resource requirements (type/name -> literal int ID)
        List<Long> resolvedResourceIds = null;
        if (!q.requiredResources.isEmpty()) {
            resolvedResourceIds = new ArrayList<Long>(q.requiredResources.size());
            for (int i = 0; i < q.requiredResources.size(); i++) {
                Integer rid = resNameToId.get(q.requiredResources.get(i));
                if (rid == null) return false;
                resolvedResourceIds.add(Long.valueOf(rid.intValue()));
            }
        }

        boolean needStrings = q.minStringCount >= 0 || !q.requiredStrings.isEmpty()
                || !q.requiredSubstrings.isEmpty() || !q.forbiddenStrings.isEmpty()
                || !q.anyStrings.isEmpty() || q.stringPattern != null;
        boolean needCalls = !q.requiredCalls.isEmpty() || !q.forbiddenCalls.isEmpty()
                || !q.anyCalls.isEmpty() || !q.minCallCounts.isEmpty();
        boolean needLiterals = !q.requiredLiterals.isEmpty() || resolvedResourceIds != null;

        boolean needCode = q.minInsns >= 0 || q.maxInsns >= 0
                || needStrings || needCalls || !q.invokesOrder.isEmpty()
                || !q.readFields.isEmpty() || !q.writtenFields.isEmpty()
                || needLiterals || !q.requiredTypes.isEmpty()
                || !q.createdInstances.isEmpty() || !q.castTargets.isEmpty() || !q.instanceOfTargets.isEmpty()
                || !q.caughtExceptions.isEmpty() || !q.switchKeys.isEmpty()
                || !q.nearConds.isEmpty()
                || q.opcodeSeq != null || q.opcodeOrder != null;

        if (!needCode) return true;
        if (rm.code == 0) return false;

        if (!q.caughtExceptions.isEmpty()) {
            Set<String> caught = dex.readCaughtExceptions(rm.code);
            if (!caught.containsAll(q.caughtExceptions)) return false;
        }
        if (!q.switchKeys.isEmpty()) {
            Set<Integer> keys = dex.readSwitchKeys(rm.code);
            if (!keys.containsAll(q.switchKeys)) return false;
        }

        List<Integer> insns = dex.instructions(rm.code);
        if (q.minInsns >= 0 && insns.size() < q.minInsns) return false;
        if (q.maxInsns >= 0 && insns.size() > q.maxInsns) return false;

        if (q.opcodeSeq != null && !dex.matchOpcodeSubsequence(insns, q.opcodeSeq, true)) return false;
        if (q.opcodeOrder != null && !dex.matchOpcodeSubsequence(insns, q.opcodeOrder, false)) return false;
        if (!q.nearConds.isEmpty()) {
            for (int i = 0; i < q.nearConds.size(); i++) {
                if (!dex.matchesNearCond(insns, q.nearConds.get(i))) return false;
            }
        }

        boolean needTraits = needStrings || needCalls || !q.invokesOrder.isEmpty()
                || !q.readFields.isEmpty() || !q.writtenFields.isEmpty()
                || needLiterals || !q.requiredTypes.isEmpty()
                || !q.createdInstances.isEmpty() || !q.castTargets.isEmpty() || !q.instanceOfTargets.isEmpty();

        if (!needTraits) return true;

        Set<String> foundStrings = needStrings ? new HashSet<String>() : null;
        Set<String> foundCalls = needCalls ? new HashSet<String>() : null;
        List<String> callOrder = !q.invokesOrder.isEmpty() ? new ArrayList<String>() : null;
        Set<String> foundReads = !q.readFields.isEmpty() ? new HashSet<String>() : null;
        Set<String> foundWrites = !q.writtenFields.isEmpty() ? new HashSet<String>() : null;
        Set<String> foundTypes = !q.requiredTypes.isEmpty() ? new HashSet<String>() : null;
        Set<Long> foundLiterals = needLiterals ? new HashSet<Long>() : null;
        Set<String> foundNews = !q.createdInstances.isEmpty() ? new HashSet<String>() : null;
        Set<String> foundCasts = !q.castTargets.isEmpty() ? new HashSet<String>() : null;
        Set<String> foundInstOf = !q.instanceOfTargets.isEmpty() ? new HashSet<String>() : null;

        dex.collectCodeTraits(rm.code, foundStrings, foundCalls, callOrder,
                foundReads, foundWrites, foundTypes, foundLiterals,
                foundNews, foundCasts, foundInstOf);

        if (q.minStringCount >= 0 && foundStrings.size() < q.minStringCount) return false;
        if (!q.requiredStrings.isEmpty() && !foundStrings.containsAll(q.requiredStrings)) return false;
        if (!q.forbiddenStrings.isEmpty()) {
            for (int i = 0; i < q.forbiddenStrings.size(); i++) {
                if (foundStrings.contains(q.forbiddenStrings.get(i))) return false;
            }
        }
        if (!q.anyStrings.isEmpty()) {
            boolean anyHit = false;
            for (int i = 0; i < q.anyStrings.size(); i++) {
                if (foundStrings.contains(q.anyStrings.get(i))) { anyHit = true; break; }
            }
            if (!anyHit) return false;
        }
        if (!q.requiredSubstrings.isEmpty()) {
            for (int i = 0; i < q.requiredSubstrings.size(); i++) {
                if (!anyContains(foundStrings, q.requiredSubstrings.get(i))) return false;
            }
        }
        if (q.stringPattern != null && !anyMatches(foundStrings, q.stringPattern)) return false;

        if (!q.requiredCalls.isEmpty()) {
            for (int i = 0; i < q.requiredCalls.size(); i++) {
                if (!anyCallMatches(foundCalls, q.requiredCalls.get(i))) return false;
            }
        }
        if (!q.forbiddenCalls.isEmpty()) {
            for (int i = 0; i < q.forbiddenCalls.size(); i++) {
                if (anyCallMatches(foundCalls, q.forbiddenCalls.get(i))) return false;
            }
        }
        if (!q.anyCalls.isEmpty()) {
            boolean anyHit = false;
            for (int i = 0; i < q.anyCalls.size(); i++) {
                if (anyCallMatches(foundCalls, q.anyCalls.get(i))) { anyHit = true; break; }
            }
            if (!anyHit) return false;
        }
        if (!q.minCallCounts.isEmpty()) {
            for (Map.Entry<String, Integer> entry : q.minCallCounts.entrySet()) {
                int cnt = dex.countMethodCalls(insns, entry.getKey());
                if (cnt < entry.getValue().intValue()) return false;
            }
        }
        if (!q.invokesOrder.isEmpty()) {
            int pos = 0;
            for (int i = 0; i < callOrder.size() && pos < q.invokesOrder.size(); i++) {
                if (singleCallMatches(callOrder.get(i), q.invokesOrder.get(pos))) {
                    pos++;
                }
            }
            if (pos < q.invokesOrder.size()) return false;
        }
        if (!q.readFields.isEmpty()) {
            for (int i = 0; i < q.readFields.size(); i++) {
                if (!anyFieldMatches(foundReads, q.readFields.get(i))) return false;
            }
        }
        if (!q.writtenFields.isEmpty()) {
            for (int i = 0; i < q.writtenFields.size(); i++) {
                if (!anyFieldMatches(foundWrites, q.writtenFields.get(i))) return false;
            }
        }
        if (!q.requiredTypes.isEmpty() && !foundTypes.containsAll(q.requiredTypes)) return false;
        if (!q.createdInstances.isEmpty() && !foundNews.containsAll(q.createdInstances)) return false;
        if (!q.castTargets.isEmpty() && !foundCasts.containsAll(q.castTargets)) return false;
        if (!q.instanceOfTargets.isEmpty() && !foundInstOf.containsAll(q.instanceOfTargets)) return false;
        if (!q.requiredLiterals.isEmpty() && !foundLiterals.containsAll(q.requiredLiterals)) return false;
        if (resolvedResourceIds != null && !foundLiterals.containsAll(resolvedResourceIds)) return false;

        return true;
    }

    private boolean matchesField(Dex dex, RawField rf,
                                 Map<Integer, Set<String>> annMap,
                                 Map<Integer, Map<String, Map<String, String>>> annValMap,
                                 boolean isStatic, Object initVal, FieldQuery q) {
        if (q.requiredFlags != 0 && (rf.accessFlags & q.requiredFlags) != q.requiredFlags) return false;
        if (q.forbiddenFlags != 0 && (rf.accessFlags & q.forbiddenFlags) != 0) return false;
        String fname = dex.fieldName(rf.index);
        if (q.nameEquals != null && !q.nameEquals.equals(fname)) return false;
        if (q.nameContains != null && !fname.contains(q.nameContains)) return false;
        if (q.namePattern != null && !q.namePattern.matcher(fname).matches()) return false;
        if (q.typeDesc != null && !q.typeDesc.equals(dex.fieldType(rf.index))) return false;
        if (q.hasInitialValue) {
            if (!isStatic || !staticValuesEqual(initVal, q.initialValue)) return false;
        }
        if (!q.requiredAnnotations.isEmpty()) {
            Set<String> anns = annMap != null ? annMap.get(rf.index) : null;
            if (anns == null) return false;
            for (int i = 0; i < q.requiredAnnotations.size(); i++) {
                if (!anns.contains(q.requiredAnnotations.get(i))) return false;
            }
        }
        if (!q.annotationValues.isEmpty() || q.genericSigContains != null) {
            Map<String, Map<String, String>> vals = annValMap != null ? annValMap.get(rf.index) : null;
            if (vals == null) return false;
            if (!matchesAnnotationValues(vals, q.annotationValues)) return false;
            if (q.genericSigContains != null && !matchesGenericSignature(vals, q.genericSigContains)) return false;
        }
        return true;
    }

    private static boolean isExcludedPackage(String javaName, List<String> excluded) {
        for (int i = 0; i < excluded.size(); i++) {
            if (javaName.startsWith(excluded.get(i))) return true;
        }
        return false;
    }

    private static Map<Integer, Set<String>> extractAnnTypeMap(Map<Integer, Map<String, Map<String, String>>> valMap) {
        if (valMap == null || valMap.isEmpty()) return Collections.emptyMap();
        Map<Integer, Set<String>> out = new HashMap<Integer, Set<String>>(valMap.size() * 2);
        for (Map.Entry<Integer, Map<String, Map<String, String>>> e : valMap.entrySet()) {
            out.put(e.getKey(), e.getValue().keySet());
        }
        return out;
    }

    private static boolean matchesAnnotationValues(Map<String, Map<String, String>> actual, List<AnnValueCond> conds) {
        for (int i = 0; i < conds.size(); i++) {
            AnnValueCond c = conds.get(i);
            Map<String, String> elems = actual.get(c.annotationDesc);
            if (elems == null) return false;
            if (c.key != null) {
                String v = elems.get(c.key);
                if (v == null) return false;
                if (c.contains ? !v.contains(c.expected) : !c.expected.equals(v)) return false;
            } else {
                boolean hit = false;
                for (String v : elems.values()) {
                    if (v != null && (c.contains ? v.contains(c.expected) : c.expected.equals(v))) {
                        hit = true;
                        break;
                    }
                }
                if (!hit) return false;
            }
        }
        return true;
    }

    private static boolean matchesGenericSignature(Map<String, Map<String, String>> annVals, String sub) {
        Map<String, String> sigAnn = annVals.get("Ldalvik/annotation/Signature;");
        if (sigAnn == null) return false;
        String val = sigAnn.get("value");
        return val != null && val.contains(sub);
    }

    private static boolean containsStaticValue(List<Object> vals, Object target) {
        for (int i = 0; i < vals.size(); i++) {
            if (staticValuesEqual(vals.get(i), target)) return true;
        }
        return false;
    }

    private static boolean staticValuesEqual(Object a, Object b) {
        if (a == b) return true;
        if (a == null || b == null) return false;
        if (a.equals(b)) return true;
        if (a instanceof Number && b instanceof Number) {
            if (a instanceof Float || a instanceof Double || b instanceof Float || b instanceof Double) {
                return Double.compare(((Number) a).doubleValue(), ((Number) b).doubleValue()) == 0;
            }
            return ((Number) a).longValue() == ((Number) b).longValue();
        }
        return false;
    }

    private static Set<String> collectFieldTypes(Dex dex, List<RawField> fields) {
        Set<String> types = new HashSet<String>(fields.size() * 2);
        for (int i = 0; i < fields.size(); i++) {
            types.add(dex.fieldType(fields.get(i).index));
        }
        return types;
    }

    private static boolean anyContains(Set<String> set, String sub) {
        for (String s : set) {
            if (s.contains(sub)) return true;
        }
        return false;
    }

    private static boolean anyMatches(Set<String> set, Pattern p) {
        for (String s : set) {
            if (p.matcher(s).find()) return true;
        }
        return false;
    }

    private static boolean singleCallMatches(String fullSig, String target) {
        // fullSig format: Lowner;->name(params)ret
        if (fullSig.equals(target)) return true;
        int arrow = fullSig.indexOf("->");
        if (arrow < 0) return false;
        int lparen = fullSig.indexOf('(', arrow + 2);
        String name = lparen > 0 ? fullSig.substring(arrow + 2, lparen) : fullSig.substring(arrow + 2);
        if (name.equals(target)) return true;
        String ownerAndName = lparen > 0 ? fullSig.substring(0, lparen) : fullSig;
        if (ownerAndName.equals(target)) return true;
        // Also support Java owner format: com.foo.Bar->baz
        int tArrow = target.indexOf("->");
        if (tArrow > 0) {
            String tOwner = toDescriptor(target.substring(0, tArrow));
            String tRest = target.substring(tArrow + 2);
            if (fullSig.startsWith(tOwner + "->")) {
                if (tRest.indexOf('(') >= 0) {
                    return fullSig.substring(tOwner.length() + 2).equals(tRest);
                }
                return name.equals(tRest);
            }
        }
        return false;
    }

    private static boolean anyCallMatches(Set<String> calls, String target) {
        for (String c : calls) {
            if (singleCallMatches(c, target)) return true;
        }
        return false;
    }

    private static boolean anyFieldMatches(Set<String> fields, String target) {
        // entry format: Lowner;->name:Ltype;
        for (String f : fields) {
            if (f.equals(target)) return true;
            int arrow = f.indexOf("->");
            int colon = f.indexOf(':', arrow + 2);
            if (arrow >= 0 && colon > arrow) {
                String name = f.substring(arrow + 2, colon);
                String type = f.substring(colon + 1);
                if (name.equals(target) || type.equals(target)) return true;
                String normType = toDescriptor(target);
                if (type.equals(normType)) return true;
                if (f.substring(0, colon).equals(target)) return true;
            }
        }
        return false;
    }

    // =========================================================================
    // Type Conversion Utilities
    // =========================================================================

    /** Converts a Java type name (e.g. {@code "int"}, {@code "java.lang.String[]"}) to a DEX descriptor. */
    public static String toDescriptor(String name) {
        if (name == null || name.length() == 0) return "";
        if ("*".equals(name)) return "*";
        if (name.startsWith("L") && name.endsWith(";")) return name;
        if (name.startsWith("[")) {
            return "[" + toDescriptor(name.substring(1));
        }
        if (name.endsWith("[]")) {
            return "[" + toDescriptor(name.substring(0, name.length() - 2));
        }
        if ("void".equals(name) || "V".equals(name)) return "V";
        if ("boolean".equals(name) || "Z".equals(name)) return "Z";
        if ("byte".equals(name) || "B".equals(name)) return "B";
        if ("short".equals(name) || "S".equals(name)) return "S";
        if ("char".equals(name) || "C".equals(name)) return "C";
        if ("int".equals(name) || "I".equals(name)) return "I";
        if ("long".equals(name) || "J".equals(name)) return "J";
        if ("float".equals(name) || "F".equals(name)) return "F";
        if ("double".equals(name) || "D".equals(name)) return "D";
        return "L" + name.replace('.', '/') + ";";
    }

    /** Converts a DEX descriptor (e.g. {@code "Ljava/lang/String;"}) to a Java class name. */
    public static String toJavaName(String descriptor) {
        if (descriptor == null || descriptor.length() == 0) return "";
        if (descriptor.startsWith("[")) {
            return toJavaName(descriptor.substring(1)) + "[]";
        }
        if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
            return descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
        }
        if ("V".equals(descriptor)) return "void";
        if ("Z".equals(descriptor)) return "boolean";
        if ("B".equals(descriptor)) return "byte";
        if ("S".equals(descriptor)) return "short";
        if ("C".equals(descriptor)) return "char";
        if ("I".equals(descriptor)) return "int";
        if ("J".equals(descriptor)) return "long";
        if ("F".equals(descriptor)) return "float";
        if ("D".equals(descriptor)) return "double";
        return descriptor;
    }

    // =========================================================================
    // Dalvik Opcode Name Lookup (Smali Mnemonic <-> Opcode Byte)
    // =========================================================================

    private static final String[] OPCODE_NAMES = new String[256];
    private static final Map<String, Integer> NAME_TO_OPCODE = new HashMap<String, Integer>(512);

    static {
        regOp(0x00, "nop");
        regOp(0x01, "move");
        regOp(0x02, "move/from16");
        regOp(0x03, "move/16");
        regOp(0x04, "move-wide");
        regOp(0x05, "move-wide/from16");
        regOp(0x06, "move-wide/16");
        regOp(0x07, "move-object");
        regOp(0x08, "move-object/from16");
        regOp(0x09, "move-object/16");
        regOp(0x0a, "move-result");
        regOp(0x0b, "move-result-wide");
        regOp(0x0c, "move-result-object");
        regOp(0x0d, "move-exception");
        regOp(0x0e, "return-void");
        regOp(0x0f, "return");
        regOp(0x10, "return-wide");
        regOp(0x11, "return-object");
        regOp(0x12, "const/4");
        regOp(0x13, "const/16");
        regOp(0x14, "const");
        regOp(0x15, "const/high16");
        regOp(0x16, "const-wide/16");
        regOp(0x17, "const-wide/32");
        regOp(0x18, "const-wide");
        regOp(0x19, "const-wide/high16");
        regOp(0x1a, "const-string");
        regOp(0x1b, "const-string/jumbo");
        regOp(0x1c, "const-class");
        regOp(0x1d, "monitor-enter");
        regOp(0x1e, "monitor-exit");
        regOp(0x1f, "check-cast");
        regOp(0x20, "instance-of");
        regOp(0x21, "array-length");
        regOp(0x22, "new-instance");
        regOp(0x23, "new-array");
        regOp(0x24, "filled-new-array");
        regOp(0x25, "filled-new-array/range");
        regOp(0x26, "fill-array-data");
        regOp(0x27, "throw");
        regOp(0x28, "goto");
        regOp(0x29, "goto/16");
        regOp(0x2a, "goto/32");
        regOp(0x2b, "packed-switch");
        regOp(0x2c, "sparse-switch");
        regOp(0x2d, "cmpl-float");
        regOp(0x2e, "cmpg-float");
        regOp(0x2f, "cmpl-double");
        regOp(0x30, "cmpg-double");
        regOp(0x31, "cmp-long");
        regOp(0x32, "if-eq");
        regOp(0x33, "if-ne");
        regOp(0x34, "if-lt");
        regOp(0x35, "if-ge");
        regOp(0x36, "if-gt");
        regOp(0x37, "if-le");
        regOp(0x38, "if-eqz");
        regOp(0x39, "if-nez");
        regOp(0x3a, "if-ltz");
        regOp(0x3b, "if-gez");
        regOp(0x3c, "if-gtz");
        regOp(0x3d, "if-lez");
        regOp(0x44, "aget");
        regOp(0x45, "aget-wide");
        regOp(0x46, "aget-object");
        regOp(0x47, "aget-boolean");
        regOp(0x48, "aget-byte");
        regOp(0x49, "aget-char");
        regOp(0x4a, "aget-short");
        regOp(0x4b, "aput");
        regOp(0x4c, "aput-wide");
        regOp(0x4d, "aput-object");
        regOp(0x4e, "aput-boolean");
        regOp(0x4f, "aput-byte");
        regOp(0x50, "aput-char");
        regOp(0x51, "aput-short");
        regOp(0x52, "iget");
        regOp(0x53, "iget-wide");
        regOp(0x54, "iget-object");
        regOp(0x55, "iget-boolean");
        regOp(0x56, "iget-byte");
        regOp(0x57, "iget-char");
        regOp(0x58, "iget-short");
        regOp(0x59, "iput");
        regOp(0x5a, "iput-wide");
        regOp(0x5b, "iput-object");
        regOp(0x5c, "iput-boolean");
        regOp(0x5d, "iput-byte");
        regOp(0x5e, "iput-char");
        regOp(0x5f, "iput-short");
        regOp(0x60, "sget");
        regOp(0x61, "sget-wide");
        regOp(0x62, "sget-object");
        regOp(0x63, "sget-boolean");
        regOp(0x64, "sget-byte");
        regOp(0x65, "sget-char");
        regOp(0x66, "sget-short");
        regOp(0x67, "sput");
        regOp(0x68, "sput-wide");
        regOp(0x69, "sput-object");
        regOp(0x6a, "sput-boolean");
        regOp(0x6b, "sput-byte");
        regOp(0x6c, "sput-char");
        regOp(0x6d, "sput-short");
        regOp(0x6e, "invoke-virtual");
        regOp(0x6f, "invoke-super");
        regOp(0x70, "invoke-direct");
        regOp(0x71, "invoke-static");
        regOp(0x72, "invoke-interface");
        regOp(0x74, "invoke-virtual/range");
        regOp(0x75, "invoke-super/range");
        regOp(0x76, "invoke-direct/range");
        regOp(0x77, "invoke-static/range");
        regOp(0x78, "invoke-interface/range");
        regOp(0x7b, "neg-int");
        regOp(0x7c, "not-int");
        regOp(0x7d, "neg-long");
        regOp(0x7e, "not-long");
        regOp(0x7f, "neg-float");
        regOp(0x80, "neg-double");
        regOp(0x81, "int-to-long");
        regOp(0x82, "int-to-float");
        regOp(0x83, "int-to-double");
        regOp(0x84, "long-to-int");
        regOp(0x85, "long-to-float");
        regOp(0x86, "long-to-double");
        regOp(0x87, "float-to-int");
        regOp(0x88, "float-to-long");
        regOp(0x89, "float-to-double");
        regOp(0x8a, "double-to-int");
        regOp(0x8b, "double-to-long");
        regOp(0x8c, "double-to-float");
        regOp(0x8d, "int-to-byte");
        regOp(0x8e, "int-to-char");
        regOp(0x8f, "int-to-short");
        regOp(0x90, "add-int");
        regOp(0x91, "sub-int");
        regOp(0x92, "mul-int");
        regOp(0x93, "div-int");
        regOp(0x94, "rem-int");
        regOp(0x95, "and-int");
        regOp(0x96, "or-int");
        regOp(0x97, "xor-int");
        regOp(0x98, "shl-int");
        regOp(0x99, "shr-int");
        regOp(0x9a, "ushr-int");
        regOp(0x9b, "add-long");
        regOp(0x9c, "sub-long");
        regOp(0x9d, "mul-long");
        regOp(0x9e, "div-long");
        regOp(0x9f, "rem-long");
        regOp(0xa0, "and-long");
        regOp(0xa1, "or-long");
        regOp(0xa2, "xor-long");
        regOp(0xa3, "shl-long");
        regOp(0xa4, "shr-long");
        regOp(0xa5, "ushr-long");
        regOp(0xa6, "add-float");
        regOp(0xa7, "sub-float");
        regOp(0xa8, "mul-float");
        regOp(0xa9, "div-float");
        regOp(0xaa, "rem-float");
        regOp(0xab, "add-double");
        regOp(0xac, "sub-double");
        regOp(0xad, "mul-double");
        regOp(0xae, "div-double");
        regOp(0xaf, "rem-double");
        regOp(0xb0, "add-int/2addr");
        regOp(0xb1, "sub-int/2addr");
        regOp(0xb2, "mul-int/2addr");
        regOp(0xb3, "div-int/2addr");
        regOp(0xb4, "rem-int/2addr");
        regOp(0xb5, "and-int/2addr");
        regOp(0xb6, "or-int/2addr");
        regOp(0xb7, "xor-int/2addr");
        regOp(0xb8, "shl-int/2addr");
        regOp(0xb9, "shr-int/2addr");
        regOp(0xba, "ushr-int/2addr");
        regOp(0xbb, "add-long/2addr");
        regOp(0xbc, "sub-long/2addr");
        regOp(0xbd, "mul-long/2addr");
        regOp(0xbe, "div-long/2addr");
        regOp(0xbf, "rem-long/2addr");
        regOp(0xc0, "and-long/2addr");
        regOp(0xc1, "or-long/2addr");
        regOp(0xc2, "xor-long/2addr");
        regOp(0xc3, "shl-long/2addr");
        regOp(0xc4, "shr-long/2addr");
        regOp(0xc5, "ushr-long/2addr");
        regOp(0xc6, "add-float/2addr");
        regOp(0xc7, "sub-float/2addr");
        regOp(0xc8, "mul-float/2addr");
        regOp(0xc9, "div-float/2addr");
        regOp(0xca, "rem-float/2addr");
        regOp(0xcb, "add-double/2addr");
        regOp(0xcc, "sub-double/2addr");
        regOp(0xcd, "mul-double/2addr");
        regOp(0xce, "div-double/2addr");
        regOp(0xcf, "rem-double/2addr");
        regOp(0xd0, "add-int/lit16");
        regOp(0xd1, "rsub-int");
        regOp(0xd2, "mul-int/lit16");
        regOp(0xd3, "div-int/lit16");
        regOp(0xd4, "rem-int/lit16");
        regOp(0xd5, "and-int/lit16");
        regOp(0xd6, "or-int/lit16");
        regOp(0xd7, "xor-int/lit16");
        regOp(0xd8, "add-int/lit8");
        regOp(0xd9, "rsub-int/lit8");
        regOp(0xda, "mul-int/lit8");
        regOp(0xdb, "div-int/lit8");
        regOp(0xdc, "rem-int/lit8");
        regOp(0xdd, "and-int/lit8");
        regOp(0xde, "or-int/lit8");
        regOp(0xdf, "xor-int/lit8");
        regOp(0xe0, "shl-int/lit8");
        regOp(0xe1, "shr-int/lit8");
        regOp(0xe2, "ushr-int/lit8");
        regOp(0xfa, "invoke-polymorphic");
        regOp(0xfb, "invoke-polymorphic/range");
        regOp(0xfc, "invoke-custom");
        regOp(0xfd, "invoke-custom/range");
        regOp(0xfe, "const-method-handle");
        regOp(0xff, "const-method-type");
    }

    private static void regOp(int code, String name) {
        OPCODE_NAMES[code] = name;
        NAME_TO_OPCODE.put(name, Integer.valueOf(code));
    }

    /**
     * Converts a Smali mnemonic (e.g. {@code "const-string"}, {@code "invoke-virtual"}, {@code "move-result"})
     * or wildcard ({@code "*"}, {@code "?"}, {@code "any"}) into its Dalvik opcode byte ({@code 0x00..0xff})
     * or {@link #ANY_OPCODE} ({@code -1}).
     */
    public static int opcodeOf(String smaliName) {
        if (smaliName == null) {
            throw new IllegalArgumentException("Opcode name must not be null");
        }
        String s = smaliName.trim().toLowerCase();
        if ("*".equals(s) || "?".equals(s) || "any".equals(s)) {
            return ANY_OPCODE;
        }
        Integer code = NAME_TO_OPCODE.get(s);
        if (code == null) {
            throw new IllegalArgumentException("Unknown Dalvik/Smali opcode: " + smaliName);
        }
        return code.intValue();
    }

    /** Converts a Dalvik opcode byte ({@code 0x00..0xff}) into its Smali mnemonic name. */
    public static String opcodeName(int opcode) {
        if (opcode == ANY_OPCODE) return "*";
        if (opcode >= 0 && opcode < 256 && OPCODE_NAMES[opcode] != null) {
            return OPCODE_NAMES[opcode];
        }
        return "0x" + Integer.toHexString(opcode & 0xff);
    }

    private static int[] parseOpcodeNames(String[] names) {
        int[] out = new int[names.length];
        for (int i = 0; i < names.length; i++) {
            out[i] = opcodeOf(names[i]);
        }
        return out;
    }

    // =========================================================================
    // Fluent Query Classes
    // =========================================================================

    public static final class ClassQuery {
        String packagePrefix;
        String nameEquals;
        String nameContains;
        Pattern namePattern;
        String sourceFile;
        String directSuperDesc;
        String recursiveSuperDesc;
        final List<String> requiredInterfaces = new ArrayList<String>();
        boolean recursiveInterfaces = true;
        int requiredFlags;
        int forbiddenFlags;
        int minFields = -1;
        int maxFields = -1;
        int minMethods = -1;
        int maxMethods = -1;
        final List<String> fieldTypes = new ArrayList<String>();
        final List<String> staticFieldTypes = new ArrayList<String>();
        final List<String> instanceFieldTypes = new ArrayList<String>();
        final List<String> fieldNames = new ArrayList<String>();
        final List<String> requiredStrings = new ArrayList<String>();
        final List<String> requiredSubstrings = new ArrayList<String>();
        Pattern stringPattern;
        final List<String> requiredCalls = new ArrayList<String>();
        final List<String> requiredTypes = new ArrayList<String>();
        final List<String> requiredAnnotations = new ArrayList<String>();
        final List<MethodQuery> methodSubQueries = new ArrayList<MethodQuery>();
        final List<String> excludedPackages = new ArrayList<String>();
        String forbiddenSuperDesc;
        final List<String> forbiddenInterfaces = new ArrayList<String>();
        final List<String> forbiddenStrings = new ArrayList<String>();
        final List<String> anyStrings = new ArrayList<String>();
        final List<String> anyCalls = new ArrayList<String>();
        final List<Object> requiredStaticFieldValues = new ArrayList<Object>();
        final List<AnnValueCond> annotationValues = new ArrayList<AnnValueCond>();
        String genericSigContains;

        public ClassQuery packagePrefix(String prefix) {
            this.packagePrefix = prefix;
            return this;
        }

        public ClassQuery nameEquals(String name) {
            this.nameEquals = name;
            return this;
        }

        public ClassQuery nameContains(String sub) {
            this.nameContains = sub;
            return this;
        }

        public ClassQuery nameMatches(String regex) {
            this.namePattern = Pattern.compile(regex);
            return this;
        }

        public ClassQuery sourceFile(String fileName) {
            this.sourceFile = fileName;
            return this;
        }

        public ClassQuery extendsClass(String superClass) {
            this.directSuperDesc = toDescriptor(superClass);
            return this;
        }

        public ClassQuery extendsRecursive(String superClass) {
            this.recursiveSuperDesc = toDescriptor(superClass);
            return this;
        }

        public ClassQuery implementsInterface(String... interfaces) {
            this.recursiveInterfaces = true;
            for (int i = 0; i < interfaces.length; i++) {
                this.requiredInterfaces.add(toDescriptor(interfaces[i]));
            }
            return this;
        }

        public ClassQuery implementsDirectInterface(String... interfaces) {
            this.recursiveInterfaces = false;
            for (int i = 0; i < interfaces.length; i++) {
                this.requiredInterfaces.add(toDescriptor(interfaces[i]));
            }
            return this;
        }

        public ClassQuery accessFlags(int required, int forbidden) {
            this.requiredFlags |= required;
            this.forbiddenFlags |= forbidden;
            return this;
        }

        public ClassQuery isPublic(boolean v) {
            return v ? accessFlags(ACC_PUBLIC, 0) : accessFlags(0, ACC_PUBLIC);
        }

        public ClassQuery isFinal(boolean v) {
            return v ? accessFlags(ACC_FINAL, 0) : accessFlags(0, ACC_FINAL);
        }

        public ClassQuery isAbstract(boolean v) {
            return v ? accessFlags(ACC_ABSTRACT, 0) : accessFlags(0, ACC_ABSTRACT);
        }

        public ClassQuery isInterface(boolean v) {
            return v ? accessFlags(ACC_INTERFACE, 0) : accessFlags(0, ACC_INTERFACE);
        }

        public ClassQuery isEnum(boolean v) {
            return v ? accessFlags(ACC_ENUM, 0) : accessFlags(0, ACC_ENUM);
        }

        public ClassQuery fieldCount(int min, int max) {
            this.minFields = min;
            this.maxFields = max;
            return this;
        }

        public ClassQuery methodCount(int min, int max) {
            this.minMethods = min;
            this.maxMethods = max;
            return this;
        }

        public ClassQuery hasFieldType(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.fieldTypes.add(toDescriptor(types[i]));
            }
            return this;
        }

        public ClassQuery hasStaticFieldType(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.staticFieldTypes.add(toDescriptor(types[i]));
            }
            return this;
        }

        public ClassQuery hasInstanceFieldType(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.instanceFieldTypes.add(toDescriptor(types[i]));
            }
            return this;
        }

        public ClassQuery hasFieldName(String... names) {
            Collections.addAll(this.fieldNames, names);
            return this;
        }

        public ClassQuery hasString(String... strings) {
            Collections.addAll(this.requiredStrings, strings);
            return this;
        }

        public ClassQuery hasStringContains(String... substrings) {
            Collections.addAll(this.requiredSubstrings, substrings);
            return this;
        }

        public ClassQuery hasStringRegex(String regex) {
            this.stringPattern = Pattern.compile(regex);
            return this;
        }

        public ClassQuery callsMethod(String... methodTargets) {
            Collections.addAll(this.requiredCalls, methodTargets);
            return this;
        }

        public ClassQuery usesType(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.requiredTypes.add(toDescriptor(types[i]));
            }
            return this;
        }

        public ClassQuery hasAnnotation(String... annotations) {
            for (int i = 0; i < annotations.length; i++) {
                this.requiredAnnotations.add(toDescriptor(annotations[i]));
            }
            return this;
        }

        public ClassQuery hasMethod(MethodQuery subQuery) {
            this.methodSubQueries.add(subQuery);
            return this;
        }

        /** Excludes classes whose Java name starts with any of the given package prefixes. */
        public ClassQuery excludePackage(String... prefixes) {
            for (int i = 0; i < prefixes.length; i++) {
                this.excludedPackages.add(prefixes[i]);
            }
            return this;
        }

        /** Requires the class NOT to extend {@code superClass} (checked recursively). */
        public ClassQuery notExtends(String superClass) {
            this.forbiddenSuperDesc = toDescriptor(superClass);
            return this;
        }

        /** Requires the class NOT to implement any of the given interfaces (checked recursively). */
        public ClassQuery notImplements(String... interfaces) {
            for (int i = 0; i < interfaces.length; i++) {
                this.forbiddenInterfaces.add(toDescriptor(interfaces[i]));
            }
            return this;
        }

        /** Requires the class NOT to reference any of the given exact string literals. */
        public ClassQuery notHasString(String... strings) {
            for (int i = 0; i < strings.length; i++) {
                this.forbiddenStrings.add(strings[i]);
            }
            return this;
        }

        /** Requires the class to reference AT LEAST ONE of the given exact string literals (OR). */
        public ClassQuery hasAnyString(String... strings) {
            for (int i = 0; i < strings.length; i++) {
                this.anyStrings.add(strings[i]);
            }
            return this;
        }

        /** Requires the class to invoke AT LEAST ONE of the given methods (OR). */
        public ClassQuery callsAnyMethod(String... methodTargets) {
            for (int i = 0; i < methodTargets.length; i++) {
                this.anyCalls.add(methodTargets[i]);
            }
            return this;
        }

        /** Matches classes having a {@code static final} field initialized to each given value (from {@code static_values_off}). */
        public ClassQuery hasStaticFieldValue(Object... values) {
            for (int i = 0; i < values.length; i++) {
                this.requiredStaticFieldValues.add(values[i]);
            }
            return this;
        }

        /** Matches classes with an annotation whose element {@code key} equals {@code value} (pass {@code key=null} to match any element). */
        public ClassQuery hasAnnotationValue(String annotationType, String key, String value) {
            this.annotationValues.add(new AnnValueCond(toDescriptor(annotationType), key, value, false));
            return this;
        }

        /** Matches classes with an annotation whose element {@code key} contains {@code substring}. */
        public ClassQuery hasAnnotationValueContains(String annotationType, String key, String substring) {
            this.annotationValues.add(new AnnValueCond(toDescriptor(annotationType), key, substring, true));
            return this;
        }

        /** Matches classes whose {@code dalvik.annotation.Signature} generic signature contains {@code substring}. */
        public ClassQuery hasGenericSignatureContains(String substring) {
            this.genericSigContains = substring;
            return this;
        }
    }

    public static final class MethodQuery {
        String inClassDesc;
        String inPackagePrefix;
        ClassQuery ownerClassQuery;
        String nameEquals;
        String nameContains;
        Pattern namePattern;
        Boolean isConstructor;
        Boolean isStaticInit;
        int requiredFlags;
        int forbiddenFlags;
        String returnTypeDesc;
        String[] exactParams;
        final List<String> containParams = new ArrayList<String>();
        int minParams = -1;
        int maxParams = -1;
        String overrideOwnerDesc;
        String overrideMethodName;
        String[] overrideParams;
        int minInsns = -1;
        int maxInsns = -1;
        int minStringCount = -1;
        final List<String> requiredStrings = new ArrayList<String>();
        final List<String> requiredSubstrings = new ArrayList<String>();
        Pattern stringPattern;
        final List<String> requiredCalls = new ArrayList<String>();
        final Map<String, Integer> minCallCounts = new HashMap<String, Integer>();
        final List<String> invokesOrder = new ArrayList<String>();
        final List<String> readFields = new ArrayList<String>();
        final List<String> writtenFields = new ArrayList<String>();
        final List<Long> requiredLiterals = new ArrayList<Long>();
        final List<String> requiredTypes = new ArrayList<String>();
        final List<String> requiredAnnotations = new ArrayList<String>();
        int[] opcodeSeq;
        int[] opcodeOrder;
        final List<String> excludedPackages = new ArrayList<String>();
        final List<String> forbiddenStrings = new ArrayList<String>();
        final List<String> anyStrings = new ArrayList<String>();
        final List<String> forbiddenCalls = new ArrayList<String>();
        final List<String> anyCalls = new ArrayList<String>();
        final List<String> requiredResources = new ArrayList<String>();
        final List<String> createdInstances = new ArrayList<String>();
        final List<String> castTargets = new ArrayList<String>();
        final List<String> instanceOfTargets = new ArrayList<String>();
        final List<String> caughtExceptions = new ArrayList<String>();
        final List<Integer> switchKeys = new ArrayList<Integer>();
        final List<AnnValueCond> annotationValues = new ArrayList<AnnValueCond>();
        final List<String> requiredParamAnnotations = new ArrayList<String>();
        String genericSigContains;
        final List<NearCond> nearConds = new ArrayList<NearCond>();

        public MethodQuery inClass(String classNameOrDesc) {
            this.inClassDesc = toDescriptor(classNameOrDesc);
            return this;
        }

        public MethodQuery inPackage(String packagePrefix) {
            this.inPackagePrefix = packagePrefix;
            return this;
        }

        public MethodQuery classQuery(ClassQuery cq) {
            this.ownerClassQuery = cq;
            return this;
        }

        public MethodQuery nameEquals(String name) {
            this.nameEquals = name;
            return this;
        }

        public MethodQuery nameContains(String sub) {
            this.nameContains = sub;
            return this;
        }

        public MethodQuery nameMatches(String regex) {
            this.namePattern = Pattern.compile(regex);
            return this;
        }

        public MethodQuery isConstructor(boolean v) {
            this.isConstructor = Boolean.valueOf(v);
            return this;
        }

        public MethodQuery isStaticInitializer(boolean v) {
            this.isStaticInit = Boolean.valueOf(v);
            return this;
        }

        public MethodQuery accessFlags(int required, int forbidden) {
            this.requiredFlags |= required;
            this.forbiddenFlags |= forbidden;
            return this;
        }

        public MethodQuery isPublic(boolean v) {
            return v ? accessFlags(ACC_PUBLIC, 0) : accessFlags(0, ACC_PUBLIC);
        }

        public MethodQuery isPrivate(boolean v) {
            return v ? accessFlags(ACC_PRIVATE, 0) : accessFlags(0, ACC_PRIVATE);
        }

        public MethodQuery isStatic(boolean v) {
            return v ? accessFlags(ACC_STATIC, 0) : accessFlags(0, ACC_STATIC);
        }

        public MethodQuery isFinal(boolean v) {
            return v ? accessFlags(ACC_FINAL, 0) : accessFlags(0, ACC_FINAL);
        }

        public MethodQuery isAbstract(boolean v) {
            return v ? accessFlags(ACC_ABSTRACT, 0) : accessFlags(0, ACC_ABSTRACT);
        }

        public MethodQuery isNative(boolean v) {
            return v ? accessFlags(ACC_NATIVE, 0) : accessFlags(0, ACC_NATIVE);
        }

        public MethodQuery isSynchronized(boolean v) {
            return v ? accessFlags(ACC_SYNCHRONIZED | ACC_DECLARED_SYNCHRONIZED, 0)
                    : accessFlags(0, ACC_SYNCHRONIZED | ACC_DECLARED_SYNCHRONIZED);
        }

        public MethodQuery returnType(String typeNameOrDesc) {
            this.returnTypeDesc = toDescriptor(typeNameOrDesc);
            return this;
        }

        public MethodQuery noArgs() {
            this.minParams = 0;
            this.maxParams = 0;
            return this;
        }

        public MethodQuery paramCount(int min, int max) {
            this.minParams = min;
            this.maxParams = max;
            return this;
        }

        public MethodQuery params(String... types) {
            this.exactParams = new String[types.length];
            for (int i = 0; i < types.length; i++) {
                this.exactParams[i] = toDescriptor(types[i]);
            }
            return this;
        }

        public MethodQuery paramsContain(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.containParams.add(toDescriptor(types[i]));
            }
            return this;
        }

        public MethodQuery overrides(String superClassOrInterface, String methodName, String... params) {
            this.overrideOwnerDesc = toDescriptor(superClassOrInterface);
            this.overrideMethodName = methodName;
            if (params != null && params.length > 0) {
                this.overrideParams = new String[params.length];
                for (int i = 0; i < params.length; i++) {
                    this.overrideParams[i] = toDescriptor(params[i]);
                }
            }
            return this;
        }

        public MethodQuery instructionCount(int min, int max) {
            this.minInsns = min;
            this.maxInsns = max;
            return this;
        }

        public MethodQuery hasStringMinCount(int count) {
            this.minStringCount = count;
            return this;
        }

        public MethodQuery hasString(String... strings) {
            Collections.addAll(this.requiredStrings, strings);
            return this;
        }

        public MethodQuery hasStringContains(String... substrings) {
            Collections.addAll(this.requiredSubstrings, substrings);
            return this;
        }

        public MethodQuery hasStringRegex(String regex) {
            this.stringPattern = Pattern.compile(regex);
            return this;
        }

        public MethodQuery callsMethod(String... targets) {
            Collections.addAll(this.requiredCalls, targets);
            return this;
        }

        public MethodQuery callsMethodAtLeast(String target, int minCount) {
            this.minCallCounts.put(target, Integer.valueOf(minCount));
            return this;
        }

        public MethodQuery invokesOrder(String... orderedTargets) {
            Collections.addAll(this.invokesOrder, orderedTargets);
            return this;
        }

        public MethodQuery readsField(String... fieldsOrTypes) {
            Collections.addAll(this.readFields, fieldsOrTypes);
            return this;
        }

        public MethodQuery writesField(String... fieldsOrTypes) {
            Collections.addAll(this.writtenFields, fieldsOrTypes);
            return this;
        }

        public MethodQuery usesLiteral(long... values) {
            for (int i = 0; i < values.length; i++) {
                this.requiredLiterals.add(Long.valueOf(values[i]));
            }
            return this;
        }

        public MethodQuery usesType(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.requiredTypes.add(toDescriptor(types[i]));
            }
            return this;
        }

        public MethodQuery hasAnnotation(String... annotations) {
            for (int i = 0; i < annotations.length; i++) {
                this.requiredAnnotations.add(toDescriptor(annotations[i]));
            }
            return this;
        }

        public MethodQuery opcodes(int... sequence) {
            this.opcodeSeq = sequence;
            return this;
        }

        /**
         * Matches a contiguous Smali instruction sequence by mnemonic names, supporting {@code "*"} or {@code "?"}
         * as single-instruction wildcards. Example: {@code opcodes("const-string", "*", "invoke-virtual", "move-result")}.
         */
        public MethodQuery opcodes(String... smaliNames) {
            this.opcodeSeq = parseOpcodeNames(smaliNames);
            return this;
        }

        public MethodQuery hasOpcodesInOrder(int... sequence) {
            this.opcodeOrder = sequence;
            return this;
        }

        /**
         * Matches Smali instructions appearing in order (non-contiguous) by mnemonic names.
         * Example: {@code hasOpcodesInOrder("const-string", "invoke-virtual", "move-result")}.
         */
        public MethodQuery hasOpcodesInOrder(String... smaliNames) {
            this.opcodeOrder = parseOpcodeNames(smaliNames);
            return this;
        }

        /**
         * Matches when a {@code const-string} loading exact string {@code str} is followed within
         * {@code 1..maxInstructionGap} instructions by an {@code invoke-*} matching {@code callTarget}.
         * Example: {@code hasStringNearCall("helo", "equals", 5)}.
         */
        public MethodQuery hasStringNearCall(String str, String callTarget, int maxInstructionGap) {
            this.nearConds.add(new NearCond(NearCond.KIND_STR_BEFORE_CALL, str, false, 0L, callTarget, maxInstructionGap));
            return this;
        }

        /** Convenience overload of {@link #hasStringNearCall(String, String, int)} with default gap of 6 instructions. */
        public MethodQuery hasStringNearCall(String str, String callTarget) {
            return hasStringNearCall(str, callTarget, 6);
        }

        /**
         * Same as {@link #hasStringNearCall(String, String, int)} but matches any string containing {@code substring}.
         */
        public MethodQuery hasStringContainsNearCall(String substring, String callTarget, int maxInstructionGap) {
            this.nearConds.add(new NearCond(NearCond.KIND_STR_BEFORE_CALL, substring, true, 0L, callTarget, maxInstructionGap));
            return this;
        }

        /**
         * Matches when an {@code invoke-*} matching {@code callTarget} is followed within
         * {@code 1..maxInstructionGap} instructions by a {@code const-string} loading {@code str}.
         */
        public MethodQuery hasCallNearString(String callTarget, String str, int maxInstructionGap) {
            this.nearConds.add(new NearCond(NearCond.KIND_CALL_BEFORE_STR, str, false, 0L, callTarget, maxInstructionGap));
            return this;
        }

        /**
         * Matches when a {@code const*} loading {@code literal} (e.g. a number or resource ID) is followed within
         * {@code 1..maxInstructionGap} instructions by an {@code invoke-*} matching {@code callTarget}.
         * Example: {@code hasLiteralNearCall(0x7f080012, "findViewById", 4)}.
         */
        public MethodQuery hasLiteralNearCall(long literal, String callTarget, int maxInstructionGap) {
            this.nearConds.add(new NearCond(NearCond.KIND_LIT_BEFORE_CALL, null, false, literal, callTarget, maxInstructionGap));
            return this;
        }

        /** Excludes methods in classes whose Java name starts with any of the given package prefixes. */
        public MethodQuery excludePackage(String... prefixes) {
            for (int i = 0; i < prefixes.length; i++) {
                this.excludedPackages.add(prefixes[i]);
            }
            return this;
        }

        public MethodQuery isSynthetic(boolean v) {
            return v ? accessFlags(ACC_SYNTHETIC, 0) : accessFlags(0, ACC_SYNTHETIC);
        }

        public MethodQuery isBridge(boolean v) {
            return v ? accessFlags(ACC_BRIDGE, 0) : accessFlags(0, ACC_BRIDGE);
        }

        /** Requires the method NOT to reference any of the given exact strings. */
        public MethodQuery notHasString(String... strings) {
            for (int i = 0; i < strings.length; i++) {
                this.forbiddenStrings.add(strings[i]);
            }
            return this;
        }

        /** Requires the method to reference AT LEAST ONE of the given exact strings (OR). */
        public MethodQuery hasAnyString(String... strings) {
            for (int i = 0; i < strings.length; i++) {
                this.anyStrings.add(strings[i]);
            }
            return this;
        }

        /** Requires the method NOT to call any of the given target methods. */
        public MethodQuery notCallsMethod(String... targets) {
            for (int i = 0; i < targets.length; i++) {
                this.forbiddenCalls.add(targets[i]);
            }
            return this;
        }

        /** Requires the method to call AT LEAST ONE of the given target methods (OR). */
        public MethodQuery callsAnyMethod(String... targets) {
            for (int i = 0; i < targets.length; i++) {
                this.anyCalls.add(targets[i]);
            }
            return this;
        }

        /** Matches methods using the given {@code float} constant(s) (via IEEE-754 raw int bits). */
        public MethodQuery usesFloat(float... values) {
            for (int i = 0; i < values.length; i++) {
                this.requiredLiterals.add(Long.valueOf(Float.floatToRawIntBits(values[i])));
            }
            return this;
        }

        /** Matches methods using the given {@code double} constant(s) (via IEEE-754 raw long bits). */
        public MethodQuery usesDouble(double... values) {
            for (int i = 0; i < values.length; i++) {
                this.requiredLiterals.add(Long.valueOf(Double.doubleToRawLongBits(values[i])));
            }
            return this;
        }

        /** Matches methods referencing a named Android resource from {@code resources.arsc}, e.g. {@code usesResource("id", "btn_login")}. */
        public MethodQuery usesResource(String type, String name) {
            this.requiredResources.add(type + "/" + name);
            return this;
        }

        /** Matches methods referencing a raw Android resource ID (e.g. {@code 0x7f080012}). */
        public MethodQuery usesResourceId(int resId) {
            this.requiredLiterals.add(Long.valueOf(resId));
            return this;
        }

        /** Matches methods that instantiate ({@code new-instance}) each given class. */
        public MethodQuery createsInstance(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.createdInstances.add(toDescriptor(types[i]));
            }
            return this;
        }

        /** Matches methods containing a {@code check-cast} to each given type. */
        public MethodQuery castsTo(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.castTargets.add(toDescriptor(types[i]));
            }
            return this;
        }

        /** Matches methods containing an {@code instance-of} check for each given type. */
        public MethodQuery checksInstanceOf(String... types) {
            for (int i = 0; i < types.length; i++) {
                this.instanceOfTargets.add(toDescriptor(types[i]));
            }
            return this;
        }

        /** Matches methods whose {@code try-catch} table catches each given Exception type. */
        public MethodQuery catchesException(String... exceptionTypes) {
            for (int i = 0; i < exceptionTypes.length; i++) {
                this.caughtExceptions.add(toDescriptor(exceptionTypes[i]));
            }
            return this;
        }

        /** Matches methods containing a {@code switch} statement ({@code packed-switch} / {@code sparse-switch}) with all given case keys. */
        public MethodQuery hasSwitchKeys(int... keys) {
            for (int i = 0; i < keys.length; i++) {
                this.switchKeys.add(Integer.valueOf(keys[i]));
            }
            return this;
        }

        /** Matches methods annotated with {@code annotationType} having element {@code key == value} (or any element if {@code key == null}). */
        public MethodQuery hasAnnotationValue(String annotationType, String key, String value) {
            this.annotationValues.add(new AnnValueCond(toDescriptor(annotationType), key, value, false));
            return this;
        }

        /** Matches methods annotated with {@code annotationType} having element {@code key} containing {@code substring}. */
        public MethodQuery hasAnnotationValueContains(String annotationType, String key, String substring) {
            this.annotationValues.add(new AnnValueCond(toDescriptor(annotationType), key, substring, true));
            return this;
        }

        /** Matches methods that have any parameter annotated with each given annotation type. */
        public MethodQuery hasParamAnnotation(String... annotations) {
            for (int i = 0; i < annotations.length; i++) {
                this.requiredParamAnnotations.add(toDescriptor(annotations[i]));
            }
            return this;
        }

        /** Matches methods whose {@code dalvik.annotation.Signature} generic signature contains {@code substring}. */
        public MethodQuery hasGenericSignatureContains(String substring) {
            this.genericSigContains = substring;
            return this;
        }
    }

    public static final class FieldQuery {
        String classDescEquals;
        ClassQuery classQuery;
        final List<String> excludedPackages = new ArrayList<String>();
        String nameEquals;
        String nameContains;
        Pattern namePattern;
        String typeDesc;
        Boolean isStatic;
        int requiredFlags;
        int forbiddenFlags;
        boolean hasInitialValue;
        Object initialValue;
        final List<String> requiredAnnotations = new ArrayList<String>();
        final List<AnnValueCond> annotationValues = new ArrayList<AnnValueCond>();
        String genericSigContains;

        public FieldQuery inClass(String classNameOrDesc) {
            this.classDescEquals = toDescriptor(classNameOrDesc);
            return this;
        }

        public FieldQuery classQuery(ClassQuery cq) {
            this.classQuery = cq;
            return this;
        }

        public FieldQuery excludePackage(String... prefixes) {
            for (int i = 0; i < prefixes.length; i++) {
                this.excludedPackages.add(prefixes[i]);
            }
            return this;
        }

        public FieldQuery nameEquals(String name) {
            this.nameEquals = name;
            return this;
        }

        public FieldQuery nameContains(String sub) {
            this.nameContains = sub;
            return this;
        }

        public FieldQuery nameMatches(String regex) {
            this.namePattern = Pattern.compile(regex);
            return this;
        }

        public FieldQuery typeEquals(String typeNameOrDesc) {
            this.typeDesc = toDescriptor(typeNameOrDesc);
            return this;
        }

        public FieldQuery isStatic(boolean v) {
            this.isStatic = Boolean.valueOf(v);
            return this;
        }

        public FieldQuery isPublic(boolean v) {
            return v ? accessFlags(ACC_PUBLIC, 0) : accessFlags(0, ACC_PUBLIC);
        }

        public FieldQuery isPrivate(boolean v) {
            return v ? accessFlags(ACC_PRIVATE, 0) : accessFlags(0, ACC_PRIVATE);
        }

        public FieldQuery isFinal(boolean v) {
            return v ? accessFlags(ACC_FINAL, 0) : accessFlags(0, ACC_FINAL);
        }

        public FieldQuery isSynthetic(boolean v) {
            return v ? accessFlags(ACC_SYNTHETIC, 0) : accessFlags(0, ACC_SYNTHETIC);
        }

        public FieldQuery accessFlags(int required, int forbidden) {
            this.requiredFlags |= required;
            this.forbiddenFlags |= forbidden;
            return this;
        }

        /** Matches {@code static final} fields initialized to {@code value} in DEX {@code static_values_off}. */
        public FieldQuery initialValue(Object value) {
            this.hasInitialValue = true;
            this.initialValue = value;
            return this;
        }

        public FieldQuery hasAnnotation(String... annotations) {
            for (int i = 0; i < annotations.length; i++) {
                this.requiredAnnotations.add(toDescriptor(annotations[i]));
            }
            return this;
        }

        public FieldQuery hasAnnotationValue(String annotationType, String key, String value) {
            this.annotationValues.add(new AnnValueCond(toDescriptor(annotationType), key, value, false));
            return this;
        }

        public FieldQuery hasAnnotationValueContains(String annotationType, String key, String substring) {
            this.annotationValues.add(new AnnValueCond(toDescriptor(annotationType), key, substring, true));
            return this;
        }

        public FieldQuery hasGenericSignatureContains(String substring) {
            this.genericSigContains = substring;
            return this;
        }
    }

    /** Named batch query container for executing multiple searches in a single DEX pass. */
    public static final class BatchQuery {
        final Map<String, ClassQuery> classQueries = new LinkedHashMap<String, ClassQuery>();
        final Map<String, MethodQuery> methodQueries = new LinkedHashMap<String, MethodQuery>();
        final Map<String, FieldQuery> fieldQueries = new LinkedHashMap<String, FieldQuery>();
        final Map<String, Integer> limits = new HashMap<String, Integer>();

        public BatchQuery addClass(String key, ClassQuery query) {
            return addClass(key, query, Integer.MAX_VALUE);
        }

        public BatchQuery addClass(String key, ClassQuery query, int limit) {
            classQueries.put(key, query);
            limits.put("C:" + key, Integer.valueOf(limit));
            return this;
        }

        public BatchQuery addMethod(String key, MethodQuery query) {
            return addMethod(key, query, Integer.MAX_VALUE);
        }

        public BatchQuery addMethod(String key, MethodQuery query, int limit) {
            methodQueries.put(key, query);
            limits.put("M:" + key, Integer.valueOf(limit));
            return this;
        }

        public BatchQuery addField(String key, FieldQuery query) {
            return addField(key, query, Integer.MAX_VALUE);
        }

        public BatchQuery addField(String key, FieldQuery query, int limit) {
            fieldQueries.put(key, query);
            limits.put("F:" + key, Integer.valueOf(limit));
            return this;
        }
    }

    /** Result bundle returned by {@link DexFinder#findBatch(BatchQuery)}. */
    public static final class BatchResult {
        final Map<String, List<ClassMatch>> classes = new LinkedHashMap<String, List<ClassMatch>>();
        final Map<String, List<MethodMatch>> methods = new LinkedHashMap<String, List<MethodMatch>>();
        final Map<String, List<FieldMatch>> fields = new LinkedHashMap<String, List<FieldMatch>>();

        public ClassMatch getClass(String key) {
            List<ClassMatch> list = classes.get(key);
            return (list == null || list.isEmpty()) ? null : list.get(0);
        }

        public List<ClassMatch> getClasses(String key) {
            List<ClassMatch> list = classes.get(key);
            return list != null ? list : Collections.<ClassMatch>emptyList();
        }

        public MethodMatch getMethod(String key) {
            List<MethodMatch> list = methods.get(key);
            return (list == null || list.isEmpty()) ? null : list.get(0);
        }

        public List<MethodMatch> getMethods(String key) {
            List<MethodMatch> list = methods.get(key);
            return list != null ? list : Collections.<MethodMatch>emptyList();
        }

        public FieldMatch getField(String key) {
            List<FieldMatch> list = fields.get(key);
            return (list == null || list.isEmpty()) ? null : list.get(0);
        }

        public List<FieldMatch> getFields(String key) {
            List<FieldMatch> list = fields.get(key);
            return list != null ? list : Collections.<FieldMatch>emptyList();
        }
    }

    private static final class AnnValueCond {
        final String annotationDesc;
        final String key;
        final String expected;
        final boolean contains;

        AnnValueCond(String annotationDesc, String key, String expected, boolean contains) {
            this.annotationDesc = annotationDesc;
            this.key = key;
            this.expected = expected;
            this.contains = contains;
        }
    }

    private static final class NearCond {
        static final int KIND_STR_BEFORE_CALL = 1;
        static final int KIND_CALL_BEFORE_STR = 2;
        static final int KIND_LIT_BEFORE_CALL = 3;

        final int kind;
        final String text;
        final boolean substring;
        final long literal;
        final String callTarget;
        final int maxGap;

        NearCond(int kind, String text, boolean substring, long literal, String callTarget, int maxGap) {
            this.kind = kind;
            this.text = text;
            this.substring = substring;
            this.literal = literal;
            this.callTarget = callTarget;
            this.maxGap = Math.max(1, maxGap);
        }
    }

    // =========================================================================
    // Match Result Models
    // =========================================================================

    public static final class ClassMatch {
        public final String className;
        public final String descriptor;
        public final String superClass;
        public final List<String> interfaces;
        public final String sourceFile;
        public final int accessFlags;
        public final Set<String> annotations;
        public final List<FieldMatch> staticFields;
        public final List<FieldMatch> instanceFields;
        public final List<MethodMatch> methods;
        public final int dexIndex;

        ClassMatch(String className, String descriptor, String superClass, List<String> interfaces,
                   String sourceFile, int accessFlags, Set<String> annotations,
                   List<FieldMatch> staticFields, List<FieldMatch> instanceFields,
                   List<MethodMatch> methods, int dexIndex) {
            this.className = className;
            this.descriptor = descriptor;
            this.superClass = superClass;
            this.interfaces = interfaces;
            this.sourceFile = sourceFile;
            this.accessFlags = accessFlags;
            this.annotations = annotations;
            this.staticFields = staticFields;
            this.instanceFields = instanceFields;
            this.methods = methods;
            this.dexIndex = dexIndex;
        }

        public Class<?> loadClass(ClassLoader loader) throws ClassNotFoundException {
            return loader.loadClass(className);
        }

        @Override
        public String toString() {
            return "ClassMatch{" + className
                    + (superClass != null ? " extends " + superClass : "")
                    + (!interfaces.isEmpty() ? " implements " + interfaces : "")
                    + ", methods=" + methods.size()
                    + ", fields=" + (staticFields.size() + instanceFields.size())
                    + ", dex=" + dexIndex + "}";
        }
    }

    public static final class MethodMatch {
        public final String className;
        public final String methodName;
        public final String descriptor;
        public final String returnType;
        public final List<String> paramTypes;
        public final int accessFlags;
        public final boolean isConstructor;
        public final boolean isStatic;
        public final int instructionCount;
        public final Set<String> strings;
        public final Set<String> calledMethods;
        public final Set<String> readFields;
        public final Set<String> writtenFields;
        public final Set<Long> literals;
        public final Set<String> annotations;
        public final int dexIndex;
        final int codeOffset;

        MethodMatch(String className, String methodName, String descriptor, String returnType,
                    List<String> paramTypes, int accessFlags, int instructionCount,
                    Set<String> strings, Set<String> calledMethods,
                    Set<String> readFields, Set<String> writtenFields, Set<Long> literals,
                    Set<String> annotations, int dexIndex, int codeOffset) {
            this.className = className;
            this.methodName = methodName;
            this.descriptor = descriptor;
            this.returnType = returnType;
            this.paramTypes = paramTypes;
            this.accessFlags = accessFlags;
            this.isConstructor = "<init>".equals(methodName);
            this.isStatic = (accessFlags & ACC_STATIC) != 0;
            this.instructionCount = instructionCount;
            this.strings = strings;
            this.calledMethods = calledMethods;
            this.readFields = readFields;
            this.writtenFields = writtenFields;
            this.literals = literals;
            this.annotations = annotations;
            this.dexIndex = dexIndex;
            this.codeOffset = codeOffset;
        }

        public String signature() {
            return className + "->" + methodName + descriptor;
        }

        public Method toMethod(ClassLoader loader) throws ClassNotFoundException, NoSuchMethodException {
            Class<?> cls = loader.loadClass(className);
            Class<?>[] pClasses = resolveParamClasses(loader, paramTypes);
            Method m = cls.getDeclaredMethod(methodName, pClasses);
            m.setAccessible(true);
            return m;
        }

        public Constructor<?> toConstructor(ClassLoader loader) throws ClassNotFoundException, NoSuchMethodException {
            Class<?> cls = loader.loadClass(className);
            Class<?>[] pClasses = resolveParamClasses(loader, paramTypes);
            Constructor<?> c = cls.getDeclaredConstructor(pClasses);
            c.setAccessible(true);
            return c;
        }

        @Override
        public String toString() {
            return "MethodMatch{" + signature() + ", insns=" + instructionCount + ", dex=" + dexIndex + "}";
        }
    }

    public static final class FieldMatch {
        public final String className;
        public final String fieldName;
        public final String type;
        public final String descriptor;
        public final int accessFlags;
        public final boolean isStatic;
        public final Set<String> annotations;
        public final int dexIndex;

        FieldMatch(String className, String fieldName, String type, String descriptor,
                   int accessFlags, boolean isStatic, Set<String> annotations, int dexIndex) {
            this.className = className;
            this.fieldName = fieldName;
            this.type = type;
            this.descriptor = descriptor;
            this.accessFlags = accessFlags;
            this.isStatic = isStatic;
            this.annotations = annotations;
            this.dexIndex = dexIndex;
        }

        public Field toField(ClassLoader loader) throws ClassNotFoundException, NoSuchFieldException {
            Class<?> cls = loader.loadClass(className);
            Field f = cls.getDeclaredField(fieldName);
            f.setAccessible(true);
            return f;
        }

        @Override
        public String toString() {
            return "FieldMatch{" + className + "->" + fieldName + ":" + descriptor + ", dex=" + dexIndex + "}";
        }
    }

    // =========================================================================
    // Auto-Cached Result Models (Zero-DEX-Load Reflection Ready)
    // =========================================================================

    public static final class CachedClass {
        public final String className;
        public final String descriptor;
        public final String superClass;
        public final boolean fromCache;

        CachedClass(String className, String descriptor, String superClass, boolean fromCache) {
            this.className = className;
            this.descriptor = descriptor;
            this.superClass = superClass;
            this.fromCache = fromCache;
        }

        public Class<?> loadClass(ClassLoader loader) throws ClassNotFoundException {
            return loader.loadClass(className);
        }

        String serialize() {
            return className + "|" + descriptor + "|" + (superClass == null ? "" : superClass);
        }

        static CachedClass deserialize(String raw) {
            if (raw == null || raw.length() == 0) return null;
            int p1 = raw.indexOf('|');
            if (p1 <= 0) return null;
            int p2 = raw.indexOf('|', p1 + 1);
            if (p2 < 0) return null;
            String cn = raw.substring(0, p1);
            String desc = raw.substring(p1 + 1, p2);
            String sup = raw.substring(p2 + 1);
            return new CachedClass(cn, desc, sup.length() == 0 ? null : sup, true);
        }

        @Override
        public String toString() {
            return "CachedClass{" + className + ", fromCache=" + fromCache + "}";
        }
    }

    public static final class CachedMethod {
        public final String className;
        public final String methodName;
        public final String descriptor;
        public final String returnType;
        public final List<String> paramTypes;
        public final boolean fromCache;

        CachedMethod(String className, String methodName, String descriptor,
                     String returnType, List<String> paramTypes, boolean fromCache) {
            this.className = className;
            this.methodName = methodName;
            this.descriptor = descriptor;
            this.returnType = returnType;
            this.paramTypes = Collections.unmodifiableList(new ArrayList<String>(paramTypes));
            this.fromCache = fromCache;
        }

        public String signature() {
            return className + "->" + methodName + descriptor;
        }

        public Method toMethod(ClassLoader loader) throws ClassNotFoundException, NoSuchMethodException {
            Class<?> cls = loader.loadClass(className);
            Class<?>[] pClasses = resolveParamClasses(loader, paramTypes);
            Method m = cls.getDeclaredMethod(methodName, pClasses);
            m.setAccessible(true);
            return m;
        }

        public Constructor<?> toConstructor(ClassLoader loader) throws ClassNotFoundException, NoSuchMethodException {
            Class<?> cls = loader.loadClass(className);
            Class<?>[] pClasses = resolveParamClasses(loader, paramTypes);
            Constructor<?> c = cls.getDeclaredConstructor(pClasses);
            c.setAccessible(true);
            return c;
        }

        String serialize() {
            return className + "|" + methodName + "|" + descriptor;
        }

        static CachedMethod deserialize(String raw) {
            if (raw == null || raw.length() == 0) return null;
            int p1 = raw.indexOf('|');
            if (p1 <= 0) return null;
            int p2 = raw.indexOf('|', p1 + 1);
            if (p2 < 0) return null;
            String cn = raw.substring(0, p1);
            String mn = raw.substring(p1 + 1, p2);
            String desc = raw.substring(p2 + 1);
            List<String> params = parseParamsFromDescriptor(desc);
            String rt = parseReturnFromDescriptor(desc);
            return new CachedMethod(cn, mn, desc, rt, params, true);
        }

        @Override
        public String toString() {
            return "CachedMethod{" + signature() + ", fromCache=" + fromCache + "}";
        }
    }

    public static final class CachedField {
        public final String className;
        public final String fieldName;
        public final String type;
        public final String descriptor;
        public final boolean fromCache;

        CachedField(String className, String fieldName, String type, String descriptor, boolean fromCache) {
            this.className = className;
            this.fieldName = fieldName;
            this.type = type;
            this.descriptor = descriptor;
            this.fromCache = fromCache;
        }

        public Field toField(ClassLoader loader) throws ClassNotFoundException, NoSuchFieldException {
            Class<?> cls = loader.loadClass(className);
            Field f = cls.getDeclaredField(fieldName);
            f.setAccessible(true);
            return f;
        }

        String serialize() {
            return className + "|" + fieldName + "|" + descriptor;
        }

        static CachedField deserialize(String raw) {
            if (raw == null || raw.length() == 0) return null;
            int p1 = raw.indexOf('|');
            if (p1 <= 0) return null;
            int p2 = raw.indexOf('|', p1 + 1);
            if (p2 < 0) return null;
            String cn = raw.substring(0, p1);
            String fn = raw.substring(p1 + 1, p2);
            String desc = raw.substring(p2 + 1);
            return new CachedField(cn, fn, toJavaName(desc), desc, true);
        }

        @Override
        public String toString() {
            return "CachedField{" + className + "->" + fieldName + ":" + descriptor + ", fromCache=" + fromCache + "}";
        }
    }

    public static final class CachedBatchResult {
        final Map<String, CachedClass> classes = new LinkedHashMap<String, CachedClass>();
        final Map<String, CachedMethod> methods = new LinkedHashMap<String, CachedMethod>();
        final Map<String, CachedField> fields = new LinkedHashMap<String, CachedField>();
        boolean fromCache;

        public boolean wasFromCache() {
            return fromCache;
        }

        public CachedClass getClass(String key) {
            return classes.get(key);
        }

        public CachedMethod getMethod(String key) {
            return methods.get(key);
        }

        public CachedField getField(String key) {
            return fields.get(key);
        }
    }

    private static List<String> parseParamsFromDescriptor(String desc) {
        List<String> out = new ArrayList<String>();
        if (desc == null || desc.length() < 2 || desc.charAt(0) != '(') return out;
        int end = desc.indexOf(')');
        if (end < 0) return out;
        int i = 1;
        while (i < end) {
            int start = i;
            while (i < end && desc.charAt(i) == '[') i++;
            if (i < end && desc.charAt(i) == 'L') {
                int semi = desc.indexOf(';', i);
                if (semi < 0 || semi >= end) break;
                i = semi + 1;
            } else {
                i++;
            }
            out.add(desc.substring(start, i));
        }
        return out;
    }

    private static String parseReturnFromDescriptor(String desc) {
        if (desc == null) return "V";
        int end = desc.indexOf(')');
        return (end >= 0 && end + 1 < desc.length()) ? desc.substring(end + 1) : "V";
    }

    private static Class<?>[] resolveParamClasses(ClassLoader loader, List<String> descs)
            throws ClassNotFoundException {
        Class<?>[] out = new Class<?>[descs.size()];
        for (int i = 0; i < descs.size(); i++) {
            out[i] = loadType(loader, descs.get(i));
        }
        return out;
    }

    private static Class<?> loadType(ClassLoader loader, String desc) throws ClassNotFoundException {
        if ("Z".equals(desc)) return boolean.class;
        if ("B".equals(desc)) return byte.class;
        if ("S".equals(desc)) return short.class;
        if ("C".equals(desc)) return char.class;
        if ("I".equals(desc)) return int.class;
        if ("J".equals(desc)) return long.class;
        if ("F".equals(desc)) return float.class;
        if ("D".equals(desc)) return double.class;
        if ("V".equals(desc)) return void.class;
        if (desc.startsWith("[")) {
            return Class.forName(desc.replace('/', '.'), false, loader);
        }
        return loader.loadClass(toJavaName(desc));
    }

    // =========================================================================
    // Low-Level DEX Binary Parser
    // =========================================================================

    // =========================================================================
    // Lightweight Android resources.arsc Parser
    // =========================================================================

    private void parseResourcesArsc(byte[] data) {
        if (data == null || data.length < 12) return;
        int rootType = le16(data, 0);
        if (rootType != 0x0002) return; // RES_TABLE_TYPE
        int rootHeader = le16(data, 2);
        int rootSize = le32(data, 4);
        int limit = Math.min(data.length, rootSize);
        int pos = rootHeader;
        while (pos + 8 <= limit) {
            int chunkType = le16(data, pos);
            int headerSize = le16(data, pos + 2);
            int chunkSize = le32(data, pos + 4);
            if (chunkSize < 8 || pos + chunkSize > limit) break;
            if (chunkType == 0x0200) { // RES_TABLE_PACKAGE_TYPE
                parseArscPackage(data, pos, headerSize, chunkSize);
            }
            pos += chunkSize;
        }
    }

    private void parseArscPackage(byte[] data, int pkgStart, int headerSize, int pkgSize) {
        if (pkgSize < 284) return;
        int pkgId = le32(data, pkgStart + 8);
        int typeStringsRel = le32(data, pkgStart + 268);
        int keyStringsRel = le32(data, pkgStart + 276);
        String[] typeStrings = typeStringsRel > 0 ? readArscStringPool(data, pkgStart + typeStringsRel) : null;
        String[] keyStrings = keyStringsRel > 0 ? readArscStringPool(data, pkgStart + keyStringsRel) : null;
        if (typeStrings == null || keyStrings == null) return;

        int pkgEnd = Math.min(data.length, pkgStart + pkgSize);
        int pos = pkgStart + headerSize;
        while (pos + 8 <= pkgEnd) {
            int chunkType = le16(data, pos);
            int chHeader = le16(data, pos + 2);
            int chSize = le32(data, pos + 4);
            if (chSize < 8 || pos + chSize > pkgEnd) break;
            if (chunkType == 0x0201) { // RES_TABLE_TYPE_TYPE
                parseArscTypeChunk(data, pos, chHeader, chSize, pkgId, typeStrings, keyStrings);
            }
            pos += chSize;
        }
    }

    private void parseArscTypeChunk(byte[] data, int start, int headerSize, int chunkSize,
                                    int pkgId, String[] typeStrings, String[] keyStrings) {
        if (headerSize < 20 || start + headerSize > data.length) return;
        int typeId = data[start + 8] & 0xff;
        int flags = data[start + 9] & 0xff;
        if (typeId <= 0 || typeId > typeStrings.length) return;
        String typeName = typeStrings[typeId - 1];
        int entryCount = le32(data, start + 12);
        int entriesStart = le32(data, start + 16);
        int offsetsBase = start + headerSize;
        int entriesBase = start + entriesStart;
        int chunkEnd = Math.min(data.length, start + chunkSize);

        boolean isSparse = (flags & 0x01) != 0;
        boolean isOffset16 = (flags & 0x02) != 0;

        for (int i = 0; i < entryCount; i++) {
            int entryIdx;
            int entryOff;
            if (isSparse) {
                int p = offsetsBase + i * 4;
                if (p + 4 > chunkEnd) break;
                entryIdx = le16(data, p);
                entryOff = le16(data, p + 2) * 4;
            } else if (isOffset16) {
                int p = offsetsBase + i * 2;
                if (p + 2 > chunkEnd) break;
                int raw = le16(data, p);
                if (raw == 0xFFFF) continue;
                entryIdx = i;
                entryOff = raw * 4;
            } else {
                int p = offsetsBase + i * 4;
                if (p + 4 > chunkEnd) break;
                int raw = le32(data, p);
                if (raw == -1) continue;
                entryIdx = i;
                entryOff = raw;
            }

            int ep = entriesBase + entryOff;
            if (ep + 8 > chunkEnd) continue;
            int eFlags = le16(data, ep + 2);
            int keyIdx;
            if ((eFlags & 0x0008) != 0) {
                // FLAG_COMPACT (Android 13+): key (u2), flags (u2), data (u4)
                keyIdx = le16(data, ep);
            } else {
                // Standard ResTable_entry: size (u2), flags (u2), key (u4)
                keyIdx = le32(data, ep + 4);
            }
            if (keyIdx < 0 || keyIdx >= keyStrings.length) continue;
            String keyName = keyStrings[keyIdx];
            int resId = (pkgId << 24) | (typeId << 16) | entryIdx;
            String fullKey = typeName + "/" + keyName;
            if (!resNameToId.containsKey(fullKey)) {
                resNameToId.put(fullKey, Integer.valueOf(resId));
                resIdToName.put(Integer.valueOf(resId), fullKey);
            }
        }
    }

    private static String[] readArscStringPool(byte[] data, int poolStart) {
        if (poolStart < 0 || poolStart + 28 > data.length) return null;
        if (le16(data, poolStart) != 0x0001) return null; // RES_STRING_POOL_TYPE
        int headerSize = le16(data, poolStart + 2);
        int stringCount = le32(data, poolStart + 8);
        int flags = le32(data, poolStart + 16);
        int stringsStart = le32(data, poolStart + 20);
        boolean isUtf8 = (flags & 0x00000100) != 0;
        String[] out = new String[stringCount];
        int offsetsBase = poolStart + headerSize;
        int dataBase = poolStart + stringsStart;
        for (int i = 0; i < stringCount; i++) {
            int offPos = offsetsBase + i * 4;
            if (offPos + 4 > data.length) break;
            int strOff = dataBase + le32(data, offPos);
            if (strOff < 0 || strOff >= data.length) {
                out[i] = "";
                continue;
            }
            if (isUtf8) {
                int p = strOff;
                int cLen = data[p++] & 0xff;
                if ((cLen & 0x80) != 0 && p < data.length) p++;
                int bLen = data[p++] & 0xff;
                if ((bLen & 0x80) != 0 && p < data.length) {
                    bLen = ((bLen & 0x7f) << 8) | (data[p++] & 0xff);
                }
                if (p + bLen > data.length) bLen = Math.max(0, data.length - p);
                try {
                    out[i] = new String(data, p, bLen, "UTF-8");
                } catch (UnsupportedEncodingException e) {
                    out[i] = new String(data, p, bLen);
                }
            } else {
                int p = strOff;
                if (p + 2 > data.length) { out[i] = ""; continue; }
                int cLen = le16(data, p);
                p += 2;
                if ((cLen & 0x8000) != 0 && p + 2 <= data.length) {
                    cLen = ((cLen & 0x7fff) << 16) | le16(data, p);
                    p += 2;
                }
                int bLen = cLen * 2;
                if (p + bLen > data.length) bLen = Math.max(0, data.length - p);
                try {
                    out[i] = new String(data, p, bLen, "UTF-16LE");
                } catch (UnsupportedEncodingException e) {
                    out[i] = new String(data, p, bLen);
                }
            }
        }
        return out;
    }

    private static int le16(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8);
    }

    private static int le32(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8)
                | ((b[o + 2] & 0xff) << 16) | ((b[o + 3] & 0xff) << 24);
    }

    private static final class ClassRef {
        final Dex dex;
        final int defOffset;
        final String descriptor;

        ClassRef(Dex dex, int defOffset, String descriptor) {
            this.dex = dex;
            this.defOffset = defOffset;
            this.descriptor = descriptor;
        }
    }

    private static final class RawMember {
        final int index;
        final int accessFlags;
        final int code;

        RawMember(int index, int accessFlags, int code) {
            this.index = index;
            this.accessFlags = accessFlags;
            this.code = code;
        }
    }

    private static final class RawField {
        final int index;
        final int accessFlags;

        RawField(int index, int accessFlags) {
            this.index = index;
            this.accessFlags = accessFlags;
        }
    }

    private static final class Dex {
        final int dexIndex;
        final byte[] b;
        private final String[] strings;
        private final int stringIdsOff;
        private final int typeIdsOff;
        private final int protoIdsOff;
        private final int fieldIdsOff;
        private final int methodIdsOff;
        private final int classDefsSize;
        private final int classDefsOff;

        Dex(int dexIndex, byte[] data) {
            this.dexIndex = dexIndex;
            this.b = data;
            this.strings = new String[u4(0x38)];
            this.stringIdsOff = u4(0x3c);
            this.typeIdsOff = u4(0x44);
            this.protoIdsOff = u4(0x4c);
            this.fieldIdsOff = u4(0x54);
            this.methodIdsOff = u4(0x5c);
            this.classDefsSize = u4(0x60);
            this.classDefsOff = u4(0x64);
        }

        int u1(int o) {
            return b[o] & 255;
        }

        int u2(int o) {
            return (b[o] & 255) | ((b[o + 1] & 255) << 8);
        }

        int s2(int o) {
            return (short) u2(o);
        }

        int u4(int o) {
            return u2(o) | (u2(o + 2) << 16);
        }

        long u8(int o) {
            return (u4(o) & 0xFFFFFFFFL) | ((u4(o + 4) & 0xFFFFFFFFL) << 32);
        }

        private int readUleb(int[] cursor) {
            int v = 0, s = 0, x;
            do {
                x = b[cursor[0]++] & 255;
                v |= (x & 127) << s;
                s += 7;
            } while (x > 127);
            return v;
        }

        private int readSleb(int[] cursor) {
            int p = cursor[0];
            int result = 0;
            int shift = 0;
            int v;
            do {
                v = b[p++] & 255;
                result |= (v & 127) << shift;
                shift += 7;
            } while ((v & 128) != 0);
            if (shift < 32 && (v & 0x40) != 0) {
                result |= -(1 << shift);
            }
            cursor[0] = p;
            return result;
        }

        String string(int i) {
            if (i < 0 || i >= strings.length) return "";
            if (strings[i] == null) {
                int[] cursor = new int[]{u4(stringIdsOff + 4 * i)};
                readUleb(cursor); // UTF-16 length
                int start = cursor[0];
                int end = start;
                while (end < b.length && b[end] != 0) end++;
                try {
                    strings[i] = new String(b, start, end - start, "UTF-8");
                } catch (UnsupportedEncodingException e) {
                    throw new AssertionError(e);
                }
            }
            return strings[i];
        }

        String type(int i) {
            return string(u4(typeIdsOff + 4 * i));
        }

        int fieldAt(int i) {
            return fieldIdsOff + 8 * i;
        }

        String fieldOwner(int i) {
            return type(u2(fieldAt(i)));
        }

        String fieldType(int i) {
            return type(u2(fieldAt(i) + 2));
        }

        String fieldName(int i) {
            return string(u4(fieldAt(i) + 4));
        }

        int methodAt(int i) {
            return methodIdsOff + 8 * i;
        }

        String methodOwner(int i) {
            return type(u2(methodAt(i)));
        }

        String methodName(int i) {
            return string(u4(methodAt(i) + 4));
        }

        String returnType(int methodIdx) {
            int protoIdx = u2(methodAt(methodIdx) + 2);
            return type(u4(protoIdsOff + 12 * protoIdx + 4));
        }

        List<String> paramTypes(int methodIdx) {
            int protoIdx = u2(methodAt(methodIdx) + 2);
            int paramsOff = u4(protoIdsOff + 12 * protoIdx + 8);
            if (paramsOff == 0) return Collections.emptyList();
            int size = u4(paramsOff);
            List<String> out = new ArrayList<String>(size);
            for (int i = 0; i < size; i++) {
                out.add(type(u2(paramsOff + 4 + 2 * i)));
            }
            return out;
        }

        String methodDescriptor(int methodIdx) {
            StringBuilder sb = new StringBuilder("(");
            List<String> params = paramTypes(methodIdx);
            for (int i = 0; i < params.size(); i++) {
                sb.append(params.get(i));
            }
            sb.append(')').append(returnType(methodIdx));
            return sb.toString();
        }

        String methodFullSig(int methodIdx) {
            return methodOwner(methodIdx) + "->" + methodName(methodIdx) + methodDescriptor(methodIdx);
        }

        int classDefsSize() {
            return classDefsSize;
        }

        int classDefAt(int i) {
            return classDefsOff + 32 * i;
        }

        List<RawMember> readMethods(int def, List<RawField> staticFieldsOut, List<RawField> instanceFieldsOut) {
            List<RawMember> out = new ArrayList<RawMember>();
            int off = u4(def + 24);
            if (off == 0) return out;
            int[] c = new int[]{off};
            int sf = readUleb(c);
            int inf = readUleb(c);
            int dm = readUleb(c);
            int vm = readUleb(c);

            int fIdx = 0;
            for (int i = 0; i < sf; i++) {
                fIdx += readUleb(c);
                int fFlags = readUleb(c);
                if (staticFieldsOut != null) staticFieldsOut.add(new RawField(fIdx, fFlags));
            }
            fIdx = 0;
            for (int i = 0; i < inf; i++) {
                fIdx += readUleb(c);
                int fFlags = readUleb(c);
                if (instanceFieldsOut != null) instanceFieldsOut.add(new RawField(fIdx, fFlags));
            }
            int mIdx = 0;
            for (int i = 0; i < dm; i++) {
                mIdx += readUleb(c);
                int mFlags = readUleb(c);
                int codeOff = readUleb(c);
                out.add(new RawMember(mIdx, mFlags, codeOff));
            }
            mIdx = 0;
            for (int i = 0; i < vm; i++) {
                mIdx += readUleb(c);
                int mFlags = readUleb(c);
                int codeOff = readUleb(c);
                out.add(new RawMember(mIdx, mFlags, codeOff));
            }
            return out;
        }

        Set<String> readClassAnnotations(int def) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptySet();
            int classAnnOff = u4(dirOff);
            if (classAnnOff == 0) return Collections.emptySet();
            return readAnnotationSet(classAnnOff);
        }

        Map<Integer, Set<String>> readFieldAnnotations(int def) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptyMap();
            int fieldsSize = u4(dirOff + 4);
            if (fieldsSize == 0) return Collections.emptyMap();
            Map<Integer, Set<String>> out = new HashMap<Integer, Set<String>>(fieldsSize * 2);
            int p = dirOff + 16;
            for (int i = 0; i < fieldsSize; i++) {
                int fieldIdx = u4(p);
                int annSetOff = u4(p + 4);
                p += 8;
                out.put(Integer.valueOf(fieldIdx), readAnnotationSet(annSetOff));
            }
            return out;
        }

        Set<String> readMethodAnnotations(int def, int targetMethodIdx) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptySet();
            int fieldsSize = u4(dirOff + 4);
            int methodsSize = u4(dirOff + 8);
            if (methodsSize == 0) return Collections.emptySet();
            int p = dirOff + 16 + 8 * fieldsSize;
            for (int i = 0; i < methodsSize; i++) {
                int methodIdx = u4(p);
                int annSetOff = u4(p + 4);
                p += 8;
                if (methodIdx == targetMethodIdx) {
                    return readAnnotationSet(annSetOff);
                }
            }
            return Collections.emptySet();
        }

        private Set<String> readAnnotationSet(int setOff) {
            if (setOff == 0) return Collections.emptySet();
            int size = u4(setOff);
            if (size == 0) return Collections.emptySet();
            Set<String> out = new LinkedHashSet<String>(size * 2);
            for (int i = 0; i < size; i++) {
                int annItemOff = u4(setOff + 4 + 4 * i);
                if (annItemOff == 0) continue;
                // annotation_item: visibility (u1) + encoded_annotation (type_idx uleb128, ...)
                int[] cursor = new int[]{annItemOff + 1};
                int typeIdx = readUleb(cursor);
                out.add(type(typeIdx));
            }
            return out;
        }

        Map<String, Map<String, String>> readClassAnnotationValues(int def) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptyMap();
            int classAnnOff = u4(dirOff);
            if (classAnnOff == 0) return Collections.emptyMap();
            return readAnnotationSetValues(classAnnOff);
        }

        Map<Integer, Map<String, Map<String, String>>> readFieldAnnotationValues(int def) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptyMap();
            int fieldsSize = u4(dirOff + 4);
            if (fieldsSize == 0) return Collections.emptyMap();
            Map<Integer, Map<String, Map<String, String>>> out = new HashMap<Integer, Map<String, Map<String, String>>>(fieldsSize * 2);
            int p = dirOff + 16;
            for (int i = 0; i < fieldsSize; i++) {
                int fieldIdx = u4(p);
                int annSetOff = u4(p + 4);
                p += 8;
                out.put(Integer.valueOf(fieldIdx), readAnnotationSetValues(annSetOff));
            }
            return out;
        }

        Map<String, Map<String, String>> readMethodAnnotationValues(int def, int targetMethodIdx) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptyMap();
            int fieldsSize = u4(dirOff + 4);
            int methodsSize = u4(dirOff + 8);
            if (methodsSize == 0) return Collections.emptyMap();
            int p = dirOff + 16 + 8 * fieldsSize;
            for (int i = 0; i < methodsSize; i++) {
                int methodIdx = u4(p);
                int annSetOff = u4(p + 4);
                p += 8;
                if (methodIdx == targetMethodIdx) {
                    return readAnnotationSetValues(annSetOff);
                }
            }
            return Collections.emptyMap();
        }

        Set<String> readMethodParamAnnotations(int def, int targetMethodIdx) {
            int dirOff = u4(def + 20);
            if (dirOff == 0) return Collections.emptySet();
            int fieldsSize = u4(dirOff + 4);
            int methodsSize = u4(dirOff + 8);
            int paramsSize = u4(dirOff + 12);
            if (paramsSize == 0) return Collections.emptySet();
            int p = dirOff + 16 + 8 * fieldsSize + 8 * methodsSize;
            for (int i = 0; i < paramsSize; i++) {
                int methodIdx = u4(p);
                int refListOff = u4(p + 4);
                p += 8;
                if (methodIdx == targetMethodIdx && refListOff != 0) {
                    int paramCount = u4(refListOff);
                    Set<String> out = new LinkedHashSet<String>();
                    for (int k = 0; k < paramCount; k++) {
                        int annSetOff = u4(refListOff + 4 + 4 * k);
                        if (annSetOff != 0) {
                            out.addAll(readAnnotationSet(annSetOff));
                        }
                    }
                    return out;
                }
            }
            return Collections.emptySet();
        }

        private Map<String, Map<String, String>> readAnnotationSetValues(int setOff) {
            if (setOff == 0) return Collections.emptyMap();
            int size = u4(setOff);
            if (size == 0) return Collections.emptyMap();
            Map<String, Map<String, String>> out = new LinkedHashMap<String, Map<String, String>>(size * 2);
            for (int i = 0; i < size; i++) {
                int annItemOff = u4(setOff + 4 + 4 * i);
                if (annItemOff == 0) continue;
                int[] cursor = new int[]{annItemOff + 1};
                int typeIdx = readUleb(cursor);
                String annType = type(typeIdx);
                int elemCount = readUleb(cursor);
                Map<String, String> elems = new LinkedHashMap<String, String>(elemCount * 2);
                for (int e = 0; e < elemCount; e++) {
                    int nameIdx = readUleb(cursor);
                    Object val = readEncodedValue(cursor);
                    elems.put(string(nameIdx), encodedValueToString(val));
                }
                out.put(annType, elems);
            }
            return out;
        }

        List<Object> readStaticValues(int def) {
            int staticValuesOff = u4(def + 28);
            if (staticValuesOff == 0) return Collections.emptyList();
            int[] cursor = new int[]{staticValuesOff};
            int size = readUleb(cursor);
            List<Object> out = new ArrayList<Object>(size);
            for (int i = 0; i < size; i++) {
                out.add(readEncodedValue(cursor));
            }
            return out;
        }

        private Object readEncodedValue(int[] cursor) {
            int header = u1(cursor[0]++);
            int valueType = header & 0x1f;
            int valueArg = (header >>> 5) & 0x07;
            int size = valueArg + 1;
            switch (valueType) {
                case 0x00: // VALUE_BYTE
                    return Byte.valueOf((byte) readSignedInt(cursor, size));
                case 0x02: // VALUE_SHORT
                    return Short.valueOf((short) readSignedInt(cursor, size));
                case 0x03: // VALUE_CHAR
                    return Character.valueOf((char) readUnsignedInt(cursor, size));
                case 0x04: // VALUE_INT
                    return Integer.valueOf((int) readSignedInt(cursor, size));
                case 0x06: // VALUE_LONG
                    return Long.valueOf(readSignedInt(cursor, size));
                case 0x10: { // VALUE_FLOAT
                    int bits = 0;
                    for (int i = 0; i < size; i++) {
                        bits |= (u1(cursor[0]++) << (i * 8));
                    }
                    bits <<= (4 - size) * 8;
                    return Float.valueOf(Float.intBitsToFloat(bits));
                }
                case 0x11: { // VALUE_DOUBLE
                    long bits = 0L;
                    for (int i = 0; i < size; i++) {
                        bits |= ((long) u1(cursor[0]++)) << (i * 8);
                    }
                    bits <<= (8 - size) * 8;
                    return Double.valueOf(Double.longBitsToDouble(bits));
                }
                case 0x15: // VALUE_METHOD_TYPE
                case 0x16: // VALUE_METHOD_HANDLE
                    return Integer.valueOf((int) readUnsignedInt(cursor, size));
                case 0x17: // VALUE_STRING
                    return string((int) readUnsignedInt(cursor, size));
                case 0x18: // VALUE_TYPE
                    return type((int) readUnsignedInt(cursor, size));
                case 0x19: { // VALUE_FIELD
                    int f = (int) readUnsignedInt(cursor, size);
                    return fieldOwner(f) + "->" + fieldName(f) + ":" + fieldType(f);
                }
                case 0x1a: // VALUE_METHOD
                    return methodFullSig((int) readUnsignedInt(cursor, size));
                case 0x1b: { // VALUE_ENUM
                    int f = (int) readUnsignedInt(cursor, size);
                    return fieldOwner(f) + "->" + fieldName(f);
                }
                case 0x1c: { // VALUE_ARRAY
                    int arrSize = readUleb(cursor);
                    List<Object> arr = new ArrayList<Object>(arrSize);
                    for (int i = 0; i < arrSize; i++) {
                        arr.add(readEncodedValue(cursor));
                    }
                    return arr;
                }
                case 0x1d: { // VALUE_ANNOTATION
                    int tIdx = readUleb(cursor);
                    int aSize = readUleb(cursor);
                    Map<String, Object> m = new LinkedHashMap<String, Object>(aSize * 2);
                    m.put("@type", type(tIdx));
                    for (int i = 0; i < aSize; i++) {
                        int nIdx = readUleb(cursor);
                        m.put(string(nIdx), readEncodedValue(cursor));
                    }
                    return m;
                }
                case 0x1e: // VALUE_NULL
                    return null;
                case 0x1f: // VALUE_BOOLEAN
                    return Boolean.valueOf(valueArg != 0);
                default:
                    cursor[0] += size;
                    return null;
            }
        }

        private long readSignedInt(int[] cursor, int size) {
            long val = 0L;
            for (int i = 0; i < size; i++) {
                val |= ((long) u1(cursor[0]++)) << (i * 8);
            }
            int shift = (8 - size) * 8;
            return (val << shift) >> shift;
        }

        private long readUnsignedInt(int[] cursor, int size) {
            long val = 0L;
            for (int i = 0; i < size; i++) {
                val |= ((long) u1(cursor[0]++)) << (i * 8);
            }
            return val;
        }

        @SuppressWarnings("unchecked")
        private static String encodedValueToString(Object val) {
            if (val == null) return "null";
            if (val instanceof List) {
                List<Object> list = (List<Object>) val;
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < list.size(); i++) {
                    sb.append(encodedValueToString(list.get(i)));
                }
                return sb.toString();
            }
            return String.valueOf(val);
        }

        Set<String> readCaughtExceptions(int code) {
            if (code == 0) return Collections.emptySet();
            int triesSize = u2(code + 6);
            if (triesSize == 0) return Collections.emptySet();
            int insnsSize = u4(code + 12);
            int p = code + 16 + 2 * insnsSize;
            if ((insnsSize & 1) != 0) p += 2; // 4-byte alignment padding
            p += triesSize * 8; // skip try_item[tries_size]
            int[] cursor = new int[]{p};
            int listSize = readUleb(cursor);
            Set<String> out = new LinkedHashSet<String>();
            for (int i = 0; i < listSize; i++) {
                int handlerSize = readSleb(cursor);
                int count = Math.abs(handlerSize);
                for (int k = 0; k < count; k++) {
                    int typeIdx = readUleb(cursor);
                    readUleb(cursor); // handler addr
                    out.add(type(typeIdx));
                }
                if (handlerSize <= 0) {
                    readUleb(cursor); // catch_all_addr
                }
            }
            return out;
        }

        Set<Integer> readSwitchKeys(int code) {
            if (code == 0) return Collections.emptySet();
            int insnsSize = u4(code + 12);
            int p = code + 16;
            int end = p + 2 * insnsSize;
            Set<Integer> keys = new HashSet<Integer>();
            while (p < end) {
                int unit = u2(p);
                if (unit == 0x0100) { // packed-switch-payload
                    int sz = u2(p + 2);
                    int firstKey = u4(p + 4);
                    for (int i = 0; i < sz; i++) {
                        keys.add(Integer.valueOf(firstKey + i));
                    }
                    p += 2 * (sz * 2 + 4);
                } else if (unit == 0x0200) { // sparse-switch-payload
                    int sz = u2(p + 2);
                    for (int i = 0; i < sz; i++) {
                        keys.add(Integer.valueOf(u4(p + 4 + i * 4)));
                    }
                    p += 2 * (sz * 4 + 2);
                } else if (unit == 0x0300) { // fill-array-data-payload
                    p += 2 * ((u2(p + 2) * u4(p + 4) + 1) / 2 + 4);
                } else {
                    p += 2 * width(unit & 255);
                }
            }
            return keys;
        }

        private static int width(int op) {
            if (op == 0x18) return 5;
            if (op == 0xfa || op == 0xfb) return 4;
            if (op == 0x03 || op == 0x06 || op == 0x09 || op == 0x14 || op == 0x17 || op == 0x1b
                    || (op >= 0x24 && op <= 0x26) || (op >= 0x2a && op <= 0x2c)
                    || (op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)
                    || op == 0xfc || op == 0xfd) return 3;
            if (op == 0x02 || op == 0x05 || op == 0x08 || op == 0x13 || op == 0x15 || op == 0x16 || op == 0x19
                    || op == 0x1a || op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22 || op == 0x23 || op == 0x29
                    || (op >= 0x2d && op <= 0x3d) || (op >= 0x44 && op <= 0x6d) || (op >= 0x90 && op <= 0xaf)
                    || (op >= 0xd0 && op <= 0xe2) || op >= 0xfe) return 2;
            return 1;
        }

        List<Integer> instructions(int code) {
            List<Integer> out = new ArrayList<Integer>();
            if (code == 0) return out;
            int insnsSize = u4(code + 12);
            int p = code + 16;
            int end = p + 2 * insnsSize;
            while (p < end) {
                int unit = u2(p);
                if (unit == 0x0100) {
                    p += 2 * (u2(p + 2) * 2 + 4);
                } else if (unit == 0x0200) {
                    p += 2 * (u2(p + 2) * 4 + 2);
                } else if (unit == 0x0300) {
                    p += 2 * ((u2(p + 2) * u4(p + 4) + 1) / 2 + 4);
                } else {
                    out.add(p);
                    p += 2 * width(unit & 255);
                }
            }
            return out;
        }

        void collectCodeTraits(int code,
                               Set<String> stringsOut,
                               Set<String> callsOut,
                               List<String> callOrderOut,
                               Set<String> readsOut,
                               Set<String> writesOut,
                               Set<String> typesOut,
                               Set<Long> literalsOut,
                               Set<String> newInstancesOut,
                               Set<String> castsOut,
                               Set<String> instanceOfOut) {
            if (code == 0) return;
            List<Integer> insns = instructions(code);
            for (int i = 0; i < insns.size(); i++) {
                int p = insns.get(i);
                int op = u1(p);
                if (stringsOut != null) {
                    if (op == 0x1a) {
                        stringsOut.add(string(u2(p + 2)));
                    } else if (op == 0x1b) {
                        stringsOut.add(string(u4(p + 2)));
                    }
                }
                if ((callsOut != null || callOrderOut != null)
                        && ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78))) {
                    String sig = methodFullSig(u2(p + 2));
                    if (callsOut != null) callsOut.add(sig);
                    if (callOrderOut != null) callOrderOut.add(sig);
                }
                if (readsOut != null && ((op >= 0x52 && op <= 0x58) || (op >= 0x60 && op <= 0x66))) {
                    int f = u2(p + 2);
                    readsOut.add(fieldOwner(f) + "->" + fieldName(f) + ":" + fieldType(f));
                }
                if (writesOut != null && ((op >= 0x59 && op <= 0x5f) || (op >= 0x67 && op <= 0x6d))) {
                    int f = u2(p + 2);
                    writesOut.add(fieldOwner(f) + "->" + fieldName(f) + ":" + fieldType(f));
                }
                if (op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22
                        || op == 0x23 || op == 0x24 || op == 0x25) {
                    String td = type(u2(p + 2));
                    if (typesOut != null) typesOut.add(td);
                    if (op == 0x22 && newInstancesOut != null) newInstancesOut.add(td);
                    if (op == 0x1f && castsOut != null) castsOut.add(td);
                    if (op == 0x20 && instanceOfOut != null) instanceOfOut.add(td);
                }
                if (literalsOut != null) {
                    if (op == 0x12) { // const/4
                        int raw = (u1(p + 1) >> 4) & 0x0f;
                        long val = (raw >= 8) ? (raw - 16) : raw;
                        literalsOut.add(Long.valueOf(val));
                    } else if (op == 0x13) { // const/16
                        literalsOut.add(Long.valueOf(s2(p + 2)));
                    } else if (op == 0x14) { // const
                        literalsOut.add(Long.valueOf(u4(p + 2)));
                    } else if (op == 0x15) { // const/high16
                        literalsOut.add(Long.valueOf(s2(p + 2) << 16));
                    } else if (op == 0x16) { // const-wide/16
                        literalsOut.add(Long.valueOf(s2(p + 2)));
                    } else if (op == 0x17) { // const-wide/32
                        literalsOut.add(Long.valueOf(u4(p + 2)));
                    } else if (op == 0x18) { // const-wide
                        literalsOut.add(Long.valueOf(u8(p + 2)));
                    } else if (op == 0x19) { // const-wide/high16
                        literalsOut.add(Long.valueOf(((long) s2(p + 2)) << 48));
                    }
                }
            }
        }

        boolean matchesNearCond(List<Integer> insns, NearCond cond) {
            int n = insns.size();
            for (int i = 0; i < n; i++) {
                int p = insns.get(i);
                int op = u1(p);
                if (cond.kind == NearCond.KIND_STR_BEFORE_CALL) {
                    String s = readConstStringAt(p, op);
                    if (s == null) continue;
                    boolean hit = cond.substring ? s.contains(cond.text) : cond.text.equals(s);
                    if (!hit) continue;
                    int end = Math.min(n - 1, i + cond.maxGap);
                    for (int j = i + 1; j <= end; j++) {
                        int pj = insns.get(j);
                        int opj = u1(pj);
                        if ((opj >= 0x6e && opj <= 0x72) || (opj >= 0x74 && opj <= 0x78)) {
                            if (singleCallMatches(methodFullSig(u2(pj + 2)), cond.callTarget)) {
                                return true;
                            }
                        }
                    }
                } else if (cond.kind == NearCond.KIND_CALL_BEFORE_STR) {
                    if (!((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78))) continue;
                    if (!singleCallMatches(methodFullSig(u2(p + 2)), cond.callTarget)) continue;
                    int end = Math.min(n - 1, i + cond.maxGap);
                    for (int j = i + 1; j <= end; j++) {
                        int pj = insns.get(j);
                        String s = readConstStringAt(pj, u1(pj));
                        if (s != null && (cond.substring ? s.contains(cond.text) : cond.text.equals(s))) {
                            return true;
                        }
                    }
                } else if (cond.kind == NearCond.KIND_LIT_BEFORE_CALL) {
                    Long lit = readConstLiteralAt(p, op);
                    if (lit == null || lit.longValue() != cond.literal) continue;
                    int end = Math.min(n - 1, i + cond.maxGap);
                    for (int j = i + 1; j <= end; j++) {
                        int pj = insns.get(j);
                        int opj = u1(pj);
                        if ((opj >= 0x6e && opj <= 0x72) || (opj >= 0x74 && opj <= 0x78)) {
                            if (singleCallMatches(methodFullSig(u2(pj + 2)), cond.callTarget)) {
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        }

        private String readConstStringAt(int p, int op) {
            if (op == 0x1a) return string(u2(p + 2));
            if (op == 0x1b) return string(u4(p + 2));
            return null;
        }

        private Long readConstLiteralAt(int p, int op) {
            if (op == 0x12) {
                int raw = (u1(p + 1) >> 4) & 0x0f;
                return Long.valueOf((raw >= 8) ? (raw - 16) : raw);
            }
            if (op == 0x13) return Long.valueOf(s2(p + 2));
            if (op == 0x14) return Long.valueOf(u4(p + 2));
            if (op == 0x15) return Long.valueOf(s2(p + 2) << 16);
            if (op == 0x16) return Long.valueOf(s2(p + 2));
            if (op == 0x17) return Long.valueOf(u4(p + 2));
            if (op == 0x18) return Long.valueOf(u8(p + 2));
            if (op == 0x19) return Long.valueOf(((long) s2(p + 2)) << 48);
            return null;
        }

        int countMethodCalls(List<Integer> insns, String target) {
            int cnt = 0;
            for (int i = 0; i < insns.size(); i++) {
                int p = insns.get(i);
                int op = u1(p);
                if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
                    if (singleCallMatches(methodFullSig(u2(p + 2)), target)) {
                        cnt++;
                    }
                }
            }
            return cnt;
        }

        boolean matchOpcodeSubsequence(List<Integer> insns, int[] pattern, boolean contiguous) {
            if (pattern.length == 0) return true;
            if (insns.size() < pattern.length) return false;
            if (contiguous) {
                int maxStart = insns.size() - pattern.length;
                for (int start = 0; start <= maxStart; start++) {
                    boolean ok = true;
                    for (int j = 0; j < pattern.length; j++) {
                        int expected = pattern[j];
                        if (expected != ANY_OPCODE && u1(insns.get(start + j)) != expected) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) return true;
                }
                return false;
            } else {
                int pos = 0;
                for (int i = 0; i < insns.size() && pos < pattern.length; i++) {
                    int expected = pattern[pos];
                    if (expected == ANY_OPCODE || u1(insns.get(i)) == expected) {
                        pos++;
                    }
                }
                return pos == pattern.length;
            }
        }

        ClassMatch buildClassMatch(int def) {
            String desc = type(u4(def));
            String javaName = toJavaName(desc);
            int flags = u4(def + 4);
            int superIdx = u4(def + 8);
            String superName = superIdx != NO_INDEX ? toJavaName(type(superIdx)) : null;

            List<String> ifList = new ArrayList<String>();
            int ifOff = u4(def + 12);
            if (ifOff != 0) {
                int ifCount = u4(ifOff);
                for (int i = 0; i < ifCount; i++) {
                    ifList.add(toJavaName(type(u2(ifOff + 4 + 2 * i))));
                }
            }

            int sfIdx = u4(def + 16);
            String sourceFile = sfIdx != NO_INDEX ? string(sfIdx) : null;
            Set<String> classAnns = readClassAnnotations(def);

            List<RawField> rawSf = new ArrayList<RawField>();
            List<RawField> rawInf = new ArrayList<RawField>();
            List<RawMember> rawMethods = readMethods(def, rawSf, rawInf);
            Map<Integer, Set<String>> fieldAnnMap = readFieldAnnotations(def);

            List<FieldMatch> sfMatches = new ArrayList<FieldMatch>(rawSf.size());
            for (int i = 0; i < rawSf.size(); i++) {
                RawField rf = rawSf.get(i);
                sfMatches.add(buildFieldMatch(desc, rf, true, fieldAnnMap.get(rf.index)));
            }
            List<FieldMatch> infMatches = new ArrayList<FieldMatch>(rawInf.size());
            for (int i = 0; i < rawInf.size(); i++) {
                RawField rf = rawInf.get(i);
                infMatches.add(buildFieldMatch(desc, rf, false, fieldAnnMap.get(rf.index)));
            }
            List<MethodMatch> mMatches = new ArrayList<MethodMatch>(rawMethods.size());
            for (int i = 0; i < rawMethods.size(); i++) {
                mMatches.add(buildMethodMatch(def, desc, rawMethods.get(i)));
            }
            return new ClassMatch(javaName, desc, superName, ifList, sourceFile, flags,
                    classAnns, sfMatches, infMatches, mMatches, dexIndex);
        }

        MethodMatch buildMethodMatch(int def, String classDesc, RawMember rm) {
            String className = toJavaName(classDesc);
            String name = methodName(rm.index);
            String descriptor = methodDescriptor(rm.index);
            String rt = returnType(rm.index);
            List<String> params = paramTypes(rm.index);

            Set<String> strs = new LinkedHashSet<String>();
            Set<String> calls = new LinkedHashSet<String>();
            Set<String> reads = new LinkedHashSet<String>();
            Set<String> writes = new LinkedHashSet<String>();
            Set<Long> lits = new LinkedHashSet<Long>();
            int insnCount = 0;
            if (rm.code != 0) {
                insnCount = instructions(rm.code).size();
                collectCodeTraits(rm.code, strs, calls, null, reads, writes, null, lits, null, null, null);
            }
            Set<String> anns = readMethodAnnotations(def, rm.index);
            return new MethodMatch(className, name, descriptor, rt, params, rm.accessFlags,
                    insnCount, strs, calls, reads, writes, lits, anns, dexIndex, rm.code);
        }

        FieldMatch buildFieldMatch(String classDesc, RawField rf, boolean isStatic, Set<String> anns) {
            String fDesc = fieldType(rf.index);
            return new FieldMatch(
                    toJavaName(classDesc),
                    fieldName(rf.index),
                    toJavaName(fDesc),
                    fDesc,
                    rf.accessFlags,
                    isStatic,
                    anns != null ? anns : Collections.<String>emptySet(),
                    dexIndex
            );
        }
    }
}
