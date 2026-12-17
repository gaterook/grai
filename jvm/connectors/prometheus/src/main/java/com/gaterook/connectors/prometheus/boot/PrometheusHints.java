package com.gaterook.connectors.prometheus.boot;

import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

/**
 * Native-image hints of the Prometheus and Alertmanager connectors; they live with the module, not in the core
 * (ARCHITECTURE.md §2.3). The connectors use no reflection: their answers are Jackson trees, their HTTP client is the
 * JDK's, and Alertmanager's regular expressions are read by RE2J, which the SSH connector brings into the image too.
 */
class PrometheusHints implements RuntimeHintsRegistrar {

  @Override
  public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
    // Tool and connection schemas are read with getResourceAsStream: null in native without this.
    hints.resources().registerPattern("connectors/prometheus/*.schema.json");
    hints.resources().registerPattern("connectors/alertmanager/*.schema.json");
  }
}
