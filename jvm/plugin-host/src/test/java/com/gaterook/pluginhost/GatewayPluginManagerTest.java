package com.gaterook.pluginhost;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.plugin.protocol.PluginManifest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pf4j.PluginDescriptor;

class GatewayPluginManagerTest {

  @Test
  void descriptorFinderReadsModuleManifestsLargerThanOneMegabyte(@TempDir Path dir) throws Exception {
    Path jar = dir.resolve("big-module.jar");
    String padding = "a".repeat(PluginManifest.MAX_BYTES + 128_000);
    String manifestJson = "{\"manifestVersion\":2,\"id\":\"big-module\",\"version\":\"2.1.1\","
        + "\"description\":\"Large multi-type module\",\"provider\":\"GateRook\",\"license\":\"Apache-2.0\","
        + "\"padding\":\"" + padding + "\"}";
    try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(jar))) {
      zip.putNextEntry(new ZipEntry(PluginManifest.FILE));
      zip.write(manifestJson.getBytes(StandardCharsets.UTF_8));
      zip.closeEntry();
    }
    var finder = new GatewayPluginManager.JsonManifestDescriptorFinder();
    assertThat(finder.isApplicable(jar)).isTrue();
    PluginDescriptor descriptor = finder.find(jar);
    assertThat(descriptor.getPluginId()).isEqualTo("big-module");
    assertThat(descriptor.getVersion()).isEqualTo("2.1.1");
    assertThat(descriptor.getProvider()).isEqualTo("GateRook");
    assertThat(descriptor.getLicense()).isEqualTo("Apache-2.0");
  }
}
