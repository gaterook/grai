package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The paths of the file tools, without I/O: what is refused, how . and .. resolve, which names are never read. */
class RemotePathsTest {

  @Test
  void dotsAndEmptySegmentsResolveAsText() throws Exception {
    assertThat(RemotePaths.normalize("/srv/app/../data", "path")).isEqualTo("/srv/data");
    assertThat(RemotePaths.normalize("//etc///nginx/./nginx.conf", "path")).isEqualTo("/etc/nginx/nginx.conf");
    assertThat(RemotePaths.normalize("/etc/nginx/", "path")).isEqualTo("/etc/nginx");
    assertThat(RemotePaths.normalize("/../../etc/hosts", "path")).as(".. stops at the root").isEqualTo("/etc/hosts");
    assertThat(RemotePaths.normalize("/", "path")).isEqualTo("/");
    assertThat(RemotePaths.normalize("/a/b/../../..", "path")).isEqualTo("/");
    assertThat(RemotePaths.normalize("/srv/we ird'name $(id).conf", "path"))
        .as("quotes, spaces and $ are data: the commands quote them").isEqualTo("/srv/we ird'name $(id).conf");
    assertThat(RemotePaths.normalize("/srv/日本語/ファイル.txt", "path")).isEqualTo("/srv/日本語/ファイル.txt");
  }

  @ParameterizedTest
  @ValueSource(strings = {"etc/hosts", "./etc/hosts", "../etc/hosts", "~/notes.txt", "", "C:\\Windows"})
  void relativePathsAreRefused(String path) {
    assertThatThrownBy(() -> RemotePaths.normalize(path, "path"))
        .isInstanceOfSatisfying(ToolRefusal.class, r -> assertThat(r.rule).isEqualTo("path-invalid"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/etc/ho\nsts", "/etc/\u0000hosts", "/etc/\u001b[31mhosts", "/etc/\u202ehosts",
      "/etc/\u200bhosts", "/etc/\u2028hosts", "/etc/\u0085hosts", "/etc/\u007fhosts", "/srv/a\\b", "/srv/\ud800x"})
  void controlInvisibleAndBrokenCharactersAreRefused(String path) {
    assertThatThrownBy(() -> RemotePaths.normalize(path, "path"))
        .isInstanceOfSatisfying(ToolRefusal.class, r -> assertThat(r.rule).isEqualTo("path-invalid"));
  }

  @Test
  void longPathsAndNamesAreRefused() {
    assertThatThrownBy(() -> RemotePaths.normalize("/" + "a".repeat(4096), "path")).isInstanceOf(ToolRefusal.class);
    assertThatThrownBy(() -> RemotePaths.normalize("/srv/" + "é".repeat(128), "path"))
        .as("256 bytes of UTF-8 in one name").hasMessageContaining("255 bytes");
    assertThat(RemotePaths.parent("/etc/hosts")).isEqualTo("/etc");
    assertThat(RemotePaths.parent("/etc")).isEqualTo("/");
    assertThat(RemotePaths.name("/etc/hosts")).isEqualTo("hosts");
  }

  /** At least what {@code s3_read_object} refuses, and the folders and names of a Unix host that hold secrets. */
  @ParameterizedTest
  @ValueSource(strings = {
      "/etc/ssl/server.pem", "/srv/tls/app.key", "/srv/certs/client.p12", "/srv/certs/store.pfx",
      "/srv/AuthKey_ABC.p8", "/srv/java/cacerts.jks", "/srv/java/app.keystore", "/srv/putty.ppk", "/srv/team.kdbx",
      "/etc/krb5.keytab", "/srv/vpn/client.ovpn", "/srv/backup.gpg",
      "/home/deploy/id_rsa", "/home/deploy/id_rsa.pub", "/tmp/id_ed25519", "/tmp/id_ecdsa_sk", "/srv/deploy_rsa",
      "/srv/github-ed25519", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key.bak",
      "/srv/app/.env", "/srv/app/.env.local", "/srv/app/.env.production", "/srv/app/.envrc", "/srv/app/prod.env",
      "/srv/app/.ENV", "/home/deploy/.aws/credentials", "/srv/credentials.json", "/srv/gcp-credentials.json",
      "/home/deploy/.git-credentials", "/srv/client_secret.json", "/srv/k8s/db-secret.yaml",
      "/srv/passwords.txt", "/srv/.vault_pass", "/etc/nginx/.htpasswd", "/etc/security/opasswd",
      "/var/lib/rancher/k3s/server/token", "/var/lib/rancher/k3s/server/node-token", "/home/u/.vault-token",
      "/srv/api.token", "/srv/access_token.json", "/etc/letsencrypt/accounts/x/private_key.json",
      "/etc/letsencrypt/live/x/privkey.pem", "/home/u/.netrc", "/home/u/.pgpass", "/home/u/.my.cnf",
      "/home/u/.npmrc", "/home/u/.pypirc", "/home/u/.yarnrc.yml", "/home/u/.dockercfg", "/home/u/.s3cfg",
      "/home/u/.terraformrc", "/srv/infra/terraform.tfstate", "/srv/infra/terraform.tfstate.backup",
      "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/master.passwd",
      "/home/u/.kube/config", "/srv/kubeconfig", "/srv/kubeconfig.yaml", "/srv/prod.kubeconfig",
      "/etc/kubernetes/admin.conf", "/etc/kubernetes/kubelet.conf", "/etc/rancher/k3s/k3s.yaml",
      "/home/u/.ssh/config2", "/home/u/.ssh/deploy", "/home/u/.gnupg/pubring.kbx", "/home/u/.docker/config.json",
      "/home/u/.config/gcloud/credentials.db", "/home/u/.config/gh/hosts.yml", "/home/u/.password-store/x",
      "/etc/ssl/private/site.crt", "/etc/pki/tls/private/x", "/run/secrets/db",
      "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
      "/var/lib/kubelet/pods/p/volumes/kubernetes.io~secret/s/data", "/home/u/.bash_history",
      "/root/.mysql_history", "/home/u/.local/share/keyrings/login.keyring", "/srv/wallet.dat",
      "/home/u/.config/rclone/rclone.conf", "/srv/app/.env~", "/srv/app/.env.bak"})
  void filesNamedLikeCredentialsAreNamed(String path) {
    assertThat(RemotePaths.credential(path, false)).as(path).isNotNull();
    assertThat(RemotePaths.credential(path, true)).as(path).isNotNull();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/etc/nginx/nginx.conf", "/etc/hosts", "/etc/passwd", "/etc/passwd-", "/etc/group",
      "/srv/app/config.yaml", "/srv/app/tokenizer.json", "/var/log/syslog", "/etc/ssh/sshd_config",
      "/etc/ssh/ssh_host_ed25519_key.pub", "/home/u/.ssh/known_hosts", "/home/u/.ssh/authorized_keys",
      "/home/u/.ssh/config", "/srv/app/.env/bin/activate", "/srv/README.md", "/etc/sudoers",
      "/etc/letsencrypt/live/x/fullchain.crt", "/srv/app/environment.ts"})
  void ordinaryFilesAreRead(String path) {
    assertThat(RemotePaths.credential(path, false)).as(path).isNull();
  }

  @Test
  void nothingInDotSshIsWritten() {
    assertThat(RemotePaths.credential("/home/u/.ssh/authorized_keys", true)).isEqualTo("SSH keys (in .ssh)");
    assertThat(RemotePaths.credential("/home/u/.ssh/config", true)).isNotNull();
    assertThat(RemotePaths.credential("/home/u/.ssh/known_hosts", false)).isNull();
    assertThat(RemotePaths.credential("/home/u/.ssh/sub/known_hosts", false)).as("deeper in .ssh").isNotNull();
    assertThat(RemotePaths.credential("/etc/nginx/nginx.conf", true)).isNull();
  }

  @Test
  void kernelViewsAndDevicesAreNotFiles() {
    assertThat(RemotePaths.pseudo("/proc/self/environ")).isTrue();
    assertThat(RemotePaths.pseudo("/proc")).isTrue();
    assertThat(RemotePaths.pseudo("/sys/kernel/x")).isTrue();
    assertThat(RemotePaths.pseudo("/dev/sda")).isTrue();
    assertThat(RemotePaths.pseudo("/devops/notes.md")).isFalse();
    assertThat(RemotePaths.pseudo("/processes")).isFalse();
  }
}
