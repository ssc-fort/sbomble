package org.sscfort.functmapping.classifier.jvm;

import java.util.Objects;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

/** A small intraprocedural constant lattice, used only for mode-dependent RandomAccessFile constructors. */
final class ConstantStrings extends BasicInterpreter {
    private static final class StringValue extends BasicValue {
        private final String value;
        StringValue(String value) {
            super(Type.getObjectType("java/lang/String"));
            this.value = value;
        }
        @Override public boolean equals(Object other) {
            return other instanceof StringValue string && value.equals(string.value);
        }
        @Override public int hashCode() { return Objects.hash(value); }
    }

    ConstantStrings() { super(Opcodes.ASM9); }

    @Override public BasicValue newOperation(AbstractInsnNode instruction) throws AnalyzerException {
        if (instruction instanceof LdcInsnNode ldc && ldc.cst instanceof String string) return new StringValue(string);
        return super.newOperation(instruction);
    }

    @Override public BasicValue merge(BasicValue left, BasicValue right) {
        if (left instanceof StringValue || right instanceof StringValue) {
            return left instanceof StringValue && right instanceof StringValue && left.equals(right)
                    ? left : BasicValue.REFERENCE_VALUE;
        }
        return super.merge(left, right);
    }

    static Frame<BasicValue>[] frames(String owner, MethodNode method) throws AnalyzerException {
        return new Analyzer<>(new ConstantStrings()).analyze(owner, method);
    }

    static String stackString(Frame<BasicValue> frame, int fromTop) {
        if (frame == null || frame.getStackSize() <= fromTop) return null;
        BasicValue value = frame.getStack(frame.getStackSize() - fromTop - 1);
        return value instanceof StringValue string ? string.value : null;
    }
}
