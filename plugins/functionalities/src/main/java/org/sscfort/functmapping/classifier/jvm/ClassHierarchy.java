package org.sscfort.functmapping.classifier.jvm;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Resolves inherited API calls using classfile headers, never loading analysed classes. */
final class ClassHierarchy {
    private record Method(String name, String descriptor) {}
    private record Header(String name, String parent, List<String> interfaces, Set<Method> methods) {}
    private final Map<String, Header> packageClasses = new HashMap<>();
    private final Map<String, Header> platformClasses = new HashMap<>();
    private final Set<String> missingPlatformClasses = new HashSet<>();

    void add(byte[] bytes) {
        Header header = header(new ClassReader(bytes));
        if (!header.name.equals("module-info") && packageClasses.putIfAbsent(header.name, header) != null) {
            throw new IllegalArgumentException("Duplicate class definition: " + header.name);
        }
    }

    /** Most-specific platform owner and (if different) the platform declaration of the inherited method. */
    List<String> platformOwners(String owner, String name, String descriptor) throws IOException {
        return resolve(owner, new Method(name, descriptor), new HashSet<>());
    }

    private List<String> resolve(String owner, Method method, Set<String> visited) throws IOException {
        if (!visited.add(owner)) return List.of();
        Header platform = platformHeader(owner);
        if (platform != null) {
            // Signature-polymorphic calls carry callsite-specific descriptors, not the declaration descriptor.
            if (platform.methods.contains(method) || isSignaturePolymorphic(owner, method.name)) return List.of(owner);
            for (String parent : parents(platform)) {
                List<String> inherited = resolve(parent, method, visited);
                if (!inherited.isEmpty()) {
                    var result = new LinkedHashSet<String>();
                    result.add(owner);
                    result.addAll(inherited);
                    return List.copyOf(result);
                }
            }
            return List.of();
        }
        Header local = packageClasses.get(owner);
        // A locally declared override is analysed in its own body; do not attribute its caller to the JDK.
        if (local == null || local.methods.contains(method) || method.name.equals("<init>")) return List.of();
        for (String parent : parents(local)) {
            List<String> inherited = resolve(parent, method, visited);
            if (!inherited.isEmpty()) return inherited;
        }
        return List.of();
    }

    private static boolean isSignaturePolymorphic(String owner, String name) {
        return owner.equals("java/lang/invoke/MethodHandle") && (name.equals("invoke") || name.equals("invokeExact"))
                || owner.equals("java/lang/invoke/VarHandle") && !name.equals("<init>");
    }

    private Header platformHeader(String owner) throws IOException {
        Header cached = platformClasses.get(owner);
        if (cached != null || missingPlatformClasses.contains(owner)) return cached;
        // The platform loader cannot resolve the input JAR or arbitrary application-classpath dependencies.
        try (var stream = ClassLoader.getPlatformClassLoader().getResourceAsStream(owner + ".class")) {
            if (stream == null) {
                missingPlatformClasses.add(owner);
                return null;
            }
            Header found = header(new ClassReader(stream));
            platformClasses.put(owner, found);
            return found;
        }
    }

    private static List<String> parents(Header header) {
        var result = new ArrayList<String>();
        if (header.parent != null) result.add(header.parent);
        result.addAll(header.interfaces);
        return result;
    }

    private static Header header(ClassReader reader) {
        Set<Method> methods = new HashSet<>();
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
                                             String[] exceptions) {
                methods.add(new Method(name, descriptor));
                return null;
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return new Header(reader.getClassName(), reader.getSuperName(), List.of(reader.getInterfaces()), Set.copyOf(methods));
    }
}
