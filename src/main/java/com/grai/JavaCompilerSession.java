package com.grai;

import com.sun.source.util.JavacTask;
import java.io.IOException;
import java.io.Writer;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import javax.tools.DiagnosticListener;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;

/** One compiler context per worker. Only supplied text and the platform classes are visible. */
final class JavaCompilerSession implements AutoCloseable {
    private final javax.tools.JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    private final StandardJavaFileManager files;

    JavaCompilerSession() throws IOException {
        if (compiler == null) throw new IOException("Java analysis requires a full JDK (21 or newer).");
        files = compiler.getStandardFileManager(d -> {}, Locale.ROOT, StandardCharsets.UTF_8);
        files.setLocationFromPaths(StandardLocation.CLASS_PATH, List.of());
        files.setLocationFromPaths(StandardLocation.SOURCE_PATH, List.of());
        files.setLocationFromPaths(StandardLocation.ANNOTATION_PROCESSOR_PATH, List.of());
    }

    JavacTask task(List<Input> sources, DiagnosticListener<JavaFileObject> diagnostics) {
        // Do not call generate() or call(). Keep javac diagnostics (including source excerpts) off stdio.
        return (JavacTask) compiler.getTask(Writer.nullWriter(), files, diagnostics,
                List.of("-proc:none", "-implicit:none", "-Xlint:none", "-Xmaxerrs", "0"), null, sources);
    }

    @Override
    public void close() throws IOException {
        files.close();
    }

    static final class Input extends SimpleJavaFileObject {
        private final String contents;

        Input(String path, String text) {
            super(uri(path), Kind.SOURCE);
            contents = text;
        }

        private static URI uri(String path) {
            try {
                return new URI("mem", null, "/" + path, null);
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("Invalid Java input name.");
            }
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return contents;
        }
    }
}
