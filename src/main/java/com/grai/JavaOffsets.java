package com.grai;

/** Maps javac's UTF-16 offsets to byte offsets in the exact UTF-8 input, including its line endings. */
final class JavaOffsets {
    private final int[] bytes;

    JavaOffsets(String source) {
        bytes = new int[source.length() + 1];
        int offset = 0;
        for (int i = 0; i < source.length(); i++) {
            bytes[i] = offset;
            int cp = source.codePointAt(i);
            if (Character.isSupplementaryCodePoint(cp)) bytes[++i] = offset;
            offset += cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4;
        }
        bytes[source.length()] = offset;
    }

    int at(int character) {
        return bytes[character];
    }
}
