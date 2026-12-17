package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** The diff an approver reads before a file is written: GNU {@code diff -u}'s hunks, exactly. */
class TextDiffTest {

  @Test
  void aNewFileIsAllAddedAgainstDevNull() {
    TextDiff.Result d = TextDiff.of("/etc/app.conf", null, "a\nb\n");

    assertThat(d.lines()).containsExactly("--- /dev/null", "+++ /etc/app.conf (after the write)", "@@ -0,0 +1,2 @@",
        "+a", "+b");
    assertThat(d.added()).isEqualTo(2);
    assertThat(d.removed()).isZero();
  }

  @Test
  void aChangedLineKeepsThreeLinesOfContext() {
    String before = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n";
    String after = "1\n2\n3\n4\nfive\n6\n7\n8\n9\n10\n";

    TextDiff.Result d = TextDiff.of("/f", before, after);

    assertThat(d.text()).isEqualTo("""
        --- /f (now)
        +++ /f (after the write)
        @@ -2,7 +2,7 @@
         2
         3
         4
        -5
        +five
         6
         7
         8
        """);
  }

  @Test
  void changesCloseTogetherShareAHunkAndFarOnesDont() {
    StringBuilder b = new StringBuilder();
    for (int i = 1; i <= 30; i++) {
      b.append(i).append('\n');
    }
    String before = b.toString();
    String near = before.replace("\n5\n", "\nfive\n").replace("\n10\n", "\nten\n");
    String far = before.replace("\n5\n", "\nfive\n").replace("\n20\n", "\ntwenty\n");

    assertThat(TextDiff.of("/f", before, near).lines()).filteredOn(l -> l.startsWith("@@")).hasSize(1);
    assertThat(TextDiff.of("/f", before, far).lines()).filteredOn(l -> l.startsWith("@@"))
        .containsExactly("@@ -2,7 +2,7 @@", "@@ -17,7 +17,7 @@");
  }

  @Test
  void aLastLineWithoutNewlineIsMarked() {
    TextDiff.Result d = TextDiff.of("/f", "a\nb", "a\nb\n");

    assertThat(d.lines()).containsExactly("--- /f (now)", "+++ /f (after the write)", "@@ -1,2 +1,2 @@", " a", "-b",
        "\\ No newline at end of file", "+b");
  }

  @Test
  void theSameTextIsNoChangeAndAnEmptyFileIsADiff() {
    assertThat(TextDiff.of("/f", "same\n", "same\n").changed()).isFalse();
    assertThat(TextDiff.of("/f", "same\n", "same\n").text()).isEmpty();
    assertThat(TextDiff.of("/f", "x\n", "").lines()).containsExactly("--- /f (now)", "+++ /f (after the write)",
        "@@ -1 +0,0 @@", "-x");
  }

  @Test
  void insertionsAndDeletionsAreTheShortestScript() {
    TextDiff.Result d = TextDiff.of("/f", "a\nb\nc\nd\n", "a\nx\nb\nd\n");

    assertThat(d.lines()).containsExactly("--- /f (now)", "+++ /f (after the write)", "@@ -1,4 +1,4 @@", " a",
        "+x", " b", "-c", " d");
    assertThat(d.added()).isEqualTo(1);
    assertThat(d.removed()).isEqualTo(1);
  }

  @Test
  void manyEditsBecomeOneBlockThatStillIsTheWholeChange() {
    StringBuilder before = new StringBuilder();
    StringBuilder after = new StringBuilder();
    for (int i = 0; i < 3000; i++) {
      before.append("old ").append(i).append('\n');
      after.append("new ").append(i).append('\n');
    }

    TextDiff.Result d = TextDiff.of("/f", before.toString(), after.toString());

    assertThat(d.removed()).isEqualTo(3000);
    assertThat(d.added()).isEqualTo(3000);
    List<String> hunks = d.lines().stream().filter(l -> l.startsWith("@@")).toList();
    assertThat(hunks).containsExactly("@@ -1,3000 +1,3000 @@");
  }
}
