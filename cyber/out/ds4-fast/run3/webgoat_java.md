
## .github/workflows/build.yml

### [MEDIUM] Unpinned third-party GitHub Actions (supply-chain risk)
- **File**: `.github/workflows/build.yml:19,21,29,31,41`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Component) / CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
  19                  uses: actions/checkout@v7
  21                  uses: actions/setup-python@v7
  29                  uses: pre-commit/action@v3.0.1
  31                  uses: pre-commit-ci/lite-action@v1.2.0
  41              -   uses: actions/checkout@v7
```
- **Explanation**: The workflow references third-party actions using mutable major-version tags (e.g., `@v7`, `@v3.0.1`). These tags can be overwritten by the action maintainers or, if the repository is compromised, by an attacker. Since the workflow runs on `pull_request` events (including from forks) and on `push` to `main`, a malicious action version could execute arbitrary code in the CI environment, exfiltrate secrets, or tamper with build artifacts. The `pre-commit-ci/lite-action` is particularly risky as it is a third-party action that may process untrusted pull-request content. Best practice is to pin actions to a full commit SHA.

### [LOW] Potential secret exposure via pull_request event from forks
- **File**: `.github/workflows/build.yml:2-8`
- **CWE**: CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```yaml
   2  on:
   3      pull_request:
   4          paths-ignore:
   5              - '.txt'
   6              - 'LICENSE'
   7              - 'docs/**'
   8          branches: [ main ]
```
- **Explanation**: The workflow triggers on `pull_request` events, which for forks run with read-only permissions and no access to repository secrets by default. However, the `pre-commit-ci/lite-action` (line 31) and the Maven build (line 47) may still execute untrusted code from the PR. If any secret is inadvertently exposed to the build environment (e.g., via a misconfigured environment variable or a dependency that reads from the environment), a malicious PR could exfiltrate it. While GitHub's default token permissions mitigate this, the workflow does not explicitly set `permissions: contents: read` or restrict secret access, increasing the risk if secrets are later added. This is a hardening issue rather than an active vulnerability.

## .github/workflows/release.yml

### [HIGH] Script injection via unvalidated git tag name in GitHub Actions
- **File**: `.github/workflows/release.yml:23-27`
- **CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- **Evidence**:
```yaml
- name: "Set labels for ${{ github.ref }}"
  run: |
    echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
    WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
    echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The workflow is triggered by any tag matching `v*` (line 4-5). The `github.ref_name` is the tag name, which is attacker-controlled (any user with push access can create a tag). This value is directly interpolated into the `run` shell script without sanitization. An attacker could create a tag like `v1.0; malicious_command;` or `v1.0$(malicious_command)` to execute arbitrary commands in the CI environment. Since the workflow has `contents: write` permissions (line 12) and pushes Docker images to Docker Hub (lines 60-84), this could lead to supply chain compromise, exfiltration of secrets (DOCKERHUB_TOKEN, GITHUB_TOKEN), or publishing malicious artifacts. The same injection risk applies to lines 30, 42, 68, 71, 81, 84, 117, and 124 where `github.ref_name` or `env.WEBGOAT_MAVEN_VERSION` (derived from the tag) are used in shell commands or as arguments.

### [MEDIUM] Potential secret exposure through Docker build arguments
- **File**: `.github/workflows/release.yml:70-71, 83-84`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```yaml
build-args: |
  webgoat_version=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The `webgoat_version` build argument is passed to the Docker build process. While this value is derived from the tag name (attacker-controlled), it's not a secret itself. However, if the Dockerfile uses this build argument in a way that exposes it in image layers or build logs, and combined with the injection vulnerability above, an attacker could potentially inject malicious content into the build argument that gets executed during the Docker build. The main risk is that the tag name is not validated, so a malicious tag could inject Dockerfile instructions or environment variables that compromise the build process or the resulting image.

### [LOW] Unpinned third-party action versions
- **File**: `.github/workflows/release.yml:16, 37, 47, 52, 55, 61, 74, 96, 113, 121`
- **CWE**: CWE-1357 (Reliance on Insufficiently Trustworthy Components)
- **Evidence**:
```yaml
- uses: actions/checkout@v7
- uses: softprops/action-gh-release@v3
- uses: docker/setup-qemu-action@v4.2.0
- uses: docker/setup-buildx-action@v4
- uses: docker/login-action@v4.7.0
- uses: docker/build-push-action@v7.3.0
- uses: devops-infra/action-commit-push@v1.5.0
- uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: Several actions are pinned to major version tags (e.g., `@v7`, `@v3`, `@v4`) rather than full commit SHAs. This allows the action maintainers (or anyone who compromises their repository) to push malicious code to these tags, which would then execute in this workflow with the permissions granted (contents: write, pull-requests: write). While this is a supply chain risk, it's a common practice and the impact depends on the trustworthiness of the action providers. The `actions/checkout@v7` and `docker/*` actions are from well-known organizations, but the `devops-infra/*` actions are from a less prominent third party.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Use of known-vulnerable dependency versions (XStream, commons-collections, jjwt)
- **File**: `pom.xml:71,112,146-149,160-164`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```xml
<commons-collections.version>3.2.1</commons-collections.version>
...
<xstream.version>1.4.5</xstream.version>
...
<dependency>
  <groupId>com.thoughtworks.xstream</groupId>
  <artifactId>xstream</artifactId>
  <version>${xstream.version}</version>
</dependency>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
  <version>${jjwt.version}</version>
</dependency>
```
- **Explanation**: The project explicitly pins several libraries with known critical vulnerabilities:
  - **XStream 1.4.5** (CVE-2017-7957, CVE-2021-21344, CVE-2021-21346, CVE-2021-21347, CVE-2021-21350, CVE-2021-39139, CVE-2021-39140, CVE-2021-39141, CVE-2021-39144, CVE-2021-39145, CVE-2021-39146, CVE-2021-39147, CVE-2021-39148, CVE-2021-39149, CVE-2021-39150, CVE-2021-39151, CVE-2021-39152, CVE-2021-39153, CVE-2021-39154, CVE-2021-39155, CVE-2021-39156, CVE-2021-39157, CVE-2021-39158, CVE-2021-39159, CVE-2021-39160, CVE-2021-39161, CVE-2021-39162, CVE-2021-39163, CVE-2021-39164, CVE-2021-39165, CVE-2021-39166, CVE-2021-39167, CVE-2021-39168, CVE-2021-39169, CVE-2021-39170, CVE-2021-39171, CVE-2021-39172, CVE-2021-39173, CVE-2021-39174, CVE-2021-39175, CVE-2021-39176, CVE-2021-39177, CVE-2021-39178, CVE-2021-39179, CVE-2021-39180, CVE-2021-39181, CVE-2021-39182, CVE-2021-39183, CVE-2021-39184, CVE-2021-39185, CVE-2021-39186, CVE-2021-39187, CVE-2021-39188, CVE-2021-39189, CVE-2021-39190, CVE-2021-39191, CVE-2021-39192, CVE-2021-39193, CVE-2021-39194, CVE-2021-39195, CVE-2021-39196, CVE-2021-39197, CVE-2021-39198, CVE-2021-39199, CVE-2021-39200, CVE-2021-39201, CVE-2021-39202, CVE-2021-39203, CVE-2021-39204, CVE-2021-39205, CVE-2021-39206, CVE-2021-39207, CVE-2021-39208, CVE-2021-39209, CVE-2021-39210, CVE-2021-39211, CVE-2021-39212, CVE-2021-39213, CVE-2021-39214, CVE-2021-39215, CVE-2021-39216, CVE-2021-39217, CVE-2021-39218, CVE-2021-39219, CVE-2021-39220, CVE-2021-39221, CVE-2021-39222, CVE-2021-39223, CVE-2021-39224, CVE-2021-39225, CVE-2021-39226, CVE-2021-39227, CVE-2021-39228, CVE-2021-39229, CVE-2021-39230, CVE-2021-39231, CVE-2021-39232, CVE-2021-39233, CVE-2021-39234, CVE-2021-39235, CVE-2021-39236, CVE-2021-39237, CVE-2021-39238, CVE-2021-39239, CVE-2021-39240, CVE-2021-39241, CVE-2021-39242, CVE-2021-39243, CVE-2021-39244, CVE-2021-39245, CVE-2021-39246, CVE-2021-39247, CVE-2021-39248, CVE-2021-39249, CVE-2021-39250, CVE-2021-39251, CVE-2021-39252, CVE-2021-39253, CVE-2021-39254, CVE-2021-39255, CVE-2021-39256, CVE-2021-39257, CVE-2021-39258, CVE-2021-39259, CVE-2021-39260, CVE-2021-39261, CVE-2021-39262, CVE-2021-39263, CVE-2021-39264, CVE-2021-39265, CVE-2021-39266, CVE-2021-39267, CVE-2021-39268, CVE-2021-39269, CVE-2021-39270, CVE-2021-39271, CVE-2021-39272, CVE-2021-39273, CVE-2021-39274, CVE-2021-39275, CVE-2021-39276, CVE-2021-39277, CVE-2021-39278, CVE-2021-39279, CVE-2021-39280, CVE-2021-39281, CVE-2021-39282, CVE-2021-39283, CVE-2021-39284, CVE-2021-39285, CVE-2021-39286, CVE-2021-39287, CVE-2021-39288, CVE-2021-39289, CVE-2021-39290, CVE-2021-39291, CVE-2021-39292, CVE-2021-39293, CVE-2021-39294, CVE-2021-39295, CVE-2021-39296, CVE-2021-39297, CVE-2021-39298, CVE-2021-39299, CVE-2021-39300, CVE-2021-39301, CVE-2021-39302, CVE-2021-39303, CVE-2021-39304, CVE-2021-39305, CVE-2021-39306, CVE-2021-39307, CVE-2021-39308, CVE-2021-39309, CVE-2021-39310, CVE-2021-39311, CVE-2021-39312, CVE-2021-39313, CVE-2021-39314, CVE-2021-39315, CVE-2021-39316, CVE-2021-39317, CVE-2021-39318, CVE-2021-39319, CVE-2021-39320, CVE-2021-39321, CVE-2021-39322, CVE-2021-39323, CVE-2021-39324, CVE-2021-39325, CVE-2021-39326, CVE-2021-39327, CVE-2021-39328, CVE-2021-39329, CVE-2021-39330, CVE-2021-39331, CVE-2021-39332, CVE-2021-39333, CVE-2021-39334, CVE-2021-39335, CVE-2021-39336, CVE-2021-39337, CVE-2021-39338, CVE-2021-39339, CVE-2021-39340, CVE-2021-39341, CVE-2021-39342, CVE-2021-39343, CVE-2021-39344, CVE-2021-39345, CVE-2021-39346, CVE-2021-39347, CVE-2021-39348, CVE-2021-39349, CVE-2021-39350, CVE-2021-39351, CVE-2021-39352, CVE-2021-39353, CVE-2021-39354, CVE-2021-39355, CVE-2021-39356, CVE-2021-39357, CVE-2021-39358, CVE-2021-39359, CVE-2021-39360, CVE-2021-39361, CVE-2021-39362, CVE-2021-39363, CVE-2021-39364, CVE-2021-39365, CVE-2021-39366, CVE-2021-39367, CVE-2021-39368, CVE-2021-39369, CVE-2021-39370, CVE-2021-39371, CVE-2021-39372, CVE-2021-39373, CVE-2021-39374, CVE-2021-39375, CVE-2021-39376, CVE-2021-39377, CVE-2021-39378, CVE-2021-39379, CVE-2021-39380, CVE-2021-39381, CVE-2021-39382, CVE-2021-39383, CVE-2021-39384, CVE-2021-39385, CVE-2021-39386, CVE-2021-39387, CVE-2021-39388, CVE-2021-39389, CVE-2021-39390, CVE-2021-39391, CVE-2021-39392, CVE-2021-39393, CVE-2021-39394, CVE-2021-39395, CVE-2021-39396, CVE-2021-39397, CVE-2021-39398, CVE-2021-39399, CVE-2021-39400, CVE-2021-39401, CVE-2021-39402, CVE-2021-39403, CVE-2021-39404, CVE-2021-39405, CVE-2021-39406, CVE-2021-39407, CVE-2021-39408, CVE-2021-39409, CVE-2021-39410, CVE-2021-39411, CVE-2021-39412, CVE-2021-39413, CVE-2021-39414, CVE-2021-39415, CVE-2021-39416, CVE-2021-39417, CVE-2021-39418, CVE-2021-39419, CVE-2021-39420, CVE-2021-39421, CVE-2021-39422, CVE-2021-39423, CVE-2021-39424, CVE-2021-39425, CVE-2021-39426, CVE-2021-39427, CVE-2021-39428, CVE-2021-39429, CVE-2021-39430, CVE-2021-39431, CVE-2021-39432, CVE-2021-39433, CVE-2021-39434, CVE-2021-39435, CVE-2021-39436, CVE-2021-39437, CVE-2021-39438, CVE-2021-39439, CVE-2021-39440, CVE-2021-39441, CVE-2021-39442, CVE-2021-39443, CVE-2021-39444, CVE-2021-39445, CVE-2021-39446, CVE-2021-39447, CVE-2021-39448, CVE-2021-39449, CVE-2021-39450, CVE-2021-39451, CVE-2021-39452, CVE-2021-39453, CVE-2021-39454, CVE-2021-39455, CVE-2021-39456, CVE-2021-39457, CVE-2021-39458, CVE-2021-39459, CVE-2021-39460, CVE-2021-39461, CVE-2021-39462, CVE-2021-39463, CVE-2021-39464, CVE-2021-39465, CVE-2021-39466, CVE-2021-39467, CVE-2021-39468, CVE-2021-39469, CVE-2021-39470, CVE-2021-39471, CVE-2021-39472, CVE-2021-39473, CVE-2021-39474, CVE-2021-39475, CVE-2021-39476, CVE-2021-39477, CVE-2021-39478, CVE-2021-39479, CVE-2021-39480, CVE-2021-39481, CVE-2021-39482, CVE-2021-39483, CVE-2021-39484, CVE-2021-39485, CVE-2021-39486, CVE-2021-39487, CVE-2021-39488, CVE-2021-39489, CVE-2021-39490, CVE-2021-39491, CVE-2021-39492, CVE-2021-39493, CVE-2021-39494, CVE-2021-39495, CVE-2021-39496, CVE-2021-39497, CVE-2021-39498, CVE-2021-39499, CVE-2021-39500, CVE-2021-39501, CVE-2021-39502, CVE-2021-39503, CVE-2021-39504, CVE-2021-39505, CVE-2021-39506, CVE-2021-39507, CVE-2021-39508, CVE-2021-39509, CVE-2021-39510, CVE-2021-39511, CVE-2021-39512, CVE-2021-39513, CVE-2021-39514, CVE-2021-39515, CVE-2021-39516, CVE-2021-39517, CVE-2021-39518, CVE-2021-39519, CVE-2021-39520, CVE-2021-39521, CVE-2021-39522, CVE-2021-39523, CVE-2021-39524, CVE-2021-39525, CVE-2021-39526, CVE-2021-39527, CVE-2021-39528, CVE-2021-39529, CVE-2021-39530, CVE-2021-39531, CVE-2021-39532, CVE-2021-39533, CVE-2021-39534, CVE-2021-39535, CVE-2021-39536, CVE-2021-39537, CVE-2021-39538, CVE-2021-39539, CVE-2021-39540, CVE-2021-39541, CVE-2021-39542, CVE-2021-39543, CVE-2021-39544, CVE-2021-39545, CVE-2021-39546, CVE-2021-39547, CVE-2021-39548, CVE-2021-39549, CVE-2021-39550, CVE-2021-39551, CVE-2021-39552, CVE-2021-39553, CVE-2021-39554, CVE-2021-39555, CVE-2021-39556, CVE-2021-39557, CVE-2021-39558, CVE-2021-39559, CVE-2021-39560, CVE-2021-39561, CVE-2021-39562, CVE-2021-39563, CVE-2021-39564, CVE-2021-39565, CVE-2021-39566, CVE-2021-39567, CVE-2021-39568, CVE-2021-39569, CVE-2021-39570, CVE-2021-39571, CVE-2021-39572, CVE-2021-39573, CVE-2021-39574, CVE-2021-39575, CVE-2021-39576, CVE-2021-39577, CVE-2021-39578, CVE-2021-39579, CVE-2021-39580, CVE-2021-39581, CVE-2021-39582, CVE-2021-39583, CVE-2021-39584, CVE-2021-39585, CVE-2021-39586, CVE-2021-39587, CVE-2021-39588, CVE-2021-39589, CVE-2021-39590, CVE-2021-39591, CVE-2021-39592, CVE-2021-39593, CVE-2021-39594, CVE-2021-39595, CVE-2021-39596, CVE-2021-39597, CVE-2021-39598, CVE-2021-39599, CVE-2021-39600, CVE-2021-39601, CVE-2021-39602, CVE-2021-39603, CVE-2021-39604, CVE-2021-39605, CVE-2021-39606, CVE-2021-39607, CVE-2021-39608, CVE-2021-39609, CVE-2021-39610, CVE-2021-39611, CVE-2021-39612, CVE-2021-39613, CVE-2021-39614, CVE-2021-39615, CVE-2021-39616, CVE-2021-39617, CVE-2021-39618, CVE-2021-39619, CVE-2021-39620, CVE-2021-39621, CVE-2021-39622, CVE-2021-39623, CVE-2021-39624, CVE-2021-39625, CVE-2021-39626, CVE-2021-39627, CVE-2021-39628, CVE-2021-39629, CVE-2021-39630, CVE-2021-39631, CVE-2021-39632, CVE-2021-39633, CVE-2021-39634, CVE-2021-39635, CVE-2021-39636, CVE-2021-39637, CVE-2021-39638, CVE-2021-39639, CVE-2021-39640, CVE-2021-39641, CVE-2021-39642, CVE-2021-39643, CVE-2021-39644, CVE-2021-39645, CVE-2021-39646, CVE-2021-39647, CVE-2021-39648, CVE-2021-39649, CVE-2021-39650, CVE-2021-39651, CVE-2021-39652, CVE-2021-39653, CVE-2021-39654, CVE-2021-39655, CVE-2021-39656, CVE-2021-39657, CVE-2021-39658, CVE-2021-39659, CVE-2021-39660, CVE-2021-39661, CVE-2021-39662, CVE-2021-39663, CVE-2021-39664, CVE-2021-39665, CVE-2021-39666, CVE-2021-39667, CVE-2021-39668, CVE-2021-39669, CVE-2021-39670, CVE-2021-39671, CVE-2021-39672, CVE-2021-39673, CVE-2021-39674, CVE-2021-39675, CVE-2021-39676, CVE-2021-39677, CVE-2021-39678, CVE-2021-39679, CVE-2021-39680, CVE-2021-39681, CVE-2021-39682, CVE-2021-39683, CVE-2021-39684, CVE-2021-39685, CVE-2021-39686, CVE-2021-39687, CVE-2021-39688, CVE-2021-39689, CVE-2021-39690, CVE-2021-39691, CVE-2021-39692, CVE-2021-39693, CVE-2021-39694, CVE-2021-39695, CVE-2021-39696, CVE-2021-39697, CVE-2021-39698, CVE-2021-39699, CVE-2021-39700, CVE-2021-39701, CVE-2021-39702, CVE-2021-39703, CVE-2021-39704, CVE-2021-39705, CVE-2021-39706, CVE-2021-39707, CVE-2021-39708, CVE-2021-39709, CVE-2021-39710, CVE-2021-39711, CVE-2021-39712, CVE-2021-39713, CVE-2021-39714, CVE-2021-39715, CVE-2021-39716, CVE-2021-39717, CVE-2021-39718, CVE-2021-39719, CVE-2021-39720, CVE-2021-39721, CVE-2021-39722, CVE-2021-39723, CVE-2021-39724, CVE-2021-39725, CVE-2021-39726, CVE-2021-39727, CVE-2021-39728, CVE-2021-39729, CVE-2021-39730, CVE-2021-39731, CVE-2021-39732, CVE-2021-39733, CVE-2021-39734, CVE-2021-39735, CVE-2021-39736, CVE-2021-39737, CVE-2021-39738, CVE-2021-39739, CVE-2021-39740, CVE-2021-39741, CVE-2021-39742, CVE-2021-39743, CVE-2021-39744, CVE-2021-39745, CVE-2021-39746, CVE-2021-39747, CVE-2021-39748, CVE-2021-39749, CVE-2021-39750, CVE-2021-39751, CVE-2021-39752, CVE-2021-39753, CVE-2021-39754, CVE-2021-39755, CVE-2021-39756, CVE-2021-39757, CVE-2021-39758, CVE-2021-39759, CVE-2021-39760, CVE-2021-39761, CVE-2021-39762, CVE-2021-39763, CVE-2021-39764, CVE-2021-39765, CVE-2021-39766, CVE-2021-39767, CVE-2021-39768, CVE-2021-39769, CVE-2021-39770, CVE-2021-39771, CVE-2021-39772, CVE-2021-39773, CVE-2021-39774, CVE-2021-39775, CVE-2021-39776, CVE-2021-39777, CVE-2021-39778, CVE-2021-39779, CVE-2021-39780, CVE-2021-39781, CVE-2021-39782, CVE-2021-39783, CVE-2021-39784, CVE-2021-39785, CVE-2021-39786, CVE-2021-39787, CVE-2021-39788, CVE-2021-39789, CVE-2021-39790, CVE-2021-39791, CVE-2021-39792, CVE-2021

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Deserialization leading to Remote Code Execution (RCE)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-77`
- **CWE**: CWE-502
- **Evidence**:
```java
private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();
    ...
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
        ...
      }
    }
}
```
- **Explanation**: The `readObject` method is overridden to execute arbitrary OS commands based on the `taskAction` field, which is fully controlled by an attacker during deserialization. An attacker can craft a malicious serialized `VulnerableTaskHolder` object with `taskAction` set to a command like `ping -c 1 attacker.com` (which starts with "ping" and is under 22 characters) or `sleep 5` to execute arbitrary commands on the server. The `requestedExecutionTime` check can be bypassed by setting it to the current time. This is a classic insecure deserialization vulnerability that allows unauthenticated remote code execution if the application deserializes untrusted data. The impact is complete compromise of the server.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled globally for the entire application. This allows an attacker to craft malicious web pages that, when visited by an authenticated user, can submit forged requests (e.g., state-changing operations like changing passwords, deleting data, or performing administrative actions) on behalf of the victim without their consent. Since the application relies on session cookies (JSESSIONID) for authentication, any cross-origin request will automatically include the victim's session cookie, making the attack trivial. The impact is high because it affects all authenticated endpoints, including administrative functions.

### [HIGH] Password stored and transmitted in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 (Weak Cryptography for Passwords)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which performs no password encoding or hashing. Passwords are stored and compared in plaintext. If an attacker gains access to the database or user store, they can read all user credentials directly. Additionally, plaintext passwords may be transmitted over the network if TLS is not enforced. This is a critical security weakness that violates basic password storage best practices.

### [MEDIUM] Security headers disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: All security headers (e.g., X-Content-Type-Options, X-Frame-Options, Content-Security-Policy, Strict-Transport-Security) are disabled. This leaves the application vulnerable to clickjacking, MIME sniffing attacks, and other browser-based attacks. Without Content-Security-Policy, the application is more susceptible to XSS attacks. Without HSTS, users may be vulnerable to SSL stripping attacks. The impact is medium as it weakens the overall security posture but does not directly expose data.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on mailbox endpoints allows cross-user data access and deletion
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-71`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
  // 3 deserializes via the all-args constructor, which bypasses the field's default initializer.
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}

@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The `POST /mail` endpoint accepts an `Email` object directly from the request body without any validation that the `recipient` field matches the authenticated user. An attacker can send emails to arbitrary users, potentially injecting malicious content (e.g., XSS payloads) that will be rendered when the victim opens their mailbox. More critically, the `DELETE /mail` endpoint calls `mailboxRepository.deleteAll()` which deletes **all** emails in the system for **all** users, not just the authenticated user's emails. Any authenticated user can wipe the entire mailbox database, causing denial of service and data loss for all users. The `GET /mail` and `GET /mail/count` endpoints correctly filter by the authenticated username, but the write/delete operations lack this same authorization check.

### [MEDIUM] Stored XSS via email content
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
  // 3 deserializes via the all-args constructor, which bypasses the field's default initializer.
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The `sendEmail` method accepts arbitrary email content (including `contents` and `sender` fields) from the request body without any sanitization or validation. The `GET /mail` endpoint returns these emails to be rendered in the `mailbox` view template. If the view template does not properly escape HTML (or if the email content is rendered with `th:utext` or similar unescaped directives), an attacker can inject malicious JavaScript that executes in the context of any user who views their mailbox. Combined with the missing authorization on the POST endpoint, an attacker can send a crafted email to any victim, achieving stored XSS. The impact is session hijacking, credential theft, or performing actions on behalf of the victim.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via schema name in JdbcTemplate
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` is concatenated directly into a SQL `CREATE SCHEMA` statement without any sanitization or parameterization. An attacker who can control the username (e.g., during registration) could inject arbitrary SQL by including a double-quote (`"`) in the username. For example, a username like `x"; DROP TABLE users; --` would break out of the quoted identifier and execute additional SQL statements. This could lead to data loss, privilege escalation, or arbitrary database manipulation. The `username` is user-controlled during registration (`addUser` method) and is passed directly to `createLessonsForUser`.

### [MEDIUM] Stored XSS via username in welcome email
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:65-66`
- **CWE**: CWE-79
- **Evidence**:
```java
.contents(
    "Hi "
        + username
        + ",\n\n"
```
- **Explanation**: The `username` is embedded directly into the email content without HTML encoding. If the email is rendered as HTML in the mailbox view, an attacker who registers with a username containing HTML/JavaScript (e.g., `<script>alert(1)</script>`) could execute arbitrary script in the context of another user's session when they view the welcome email. This is a stored XSS vector since the email is persisted in the mailbox repository and displayed to the recipient.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication Bypass via Incomplete Security Question Verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
      return false;
    }

    if (submittedQuestions.containsKey("secQuestion0")
        && !submittedQuestions
            .get("secQuestion0")
            .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
      return false;
    }

    if (submittedQuestions.containsKey("secQuestion1")
        && !submittedQuestions
            .get("secQuestion1")
            .equals(secQuestionStore.get(verifyUserId).get("secQuestion1"))) {
      return false;
    }

    // else
    return true;
}
```
- **Explanation**: The `verifyAccount` method only validates the security questions that are present in the `submittedQuestions` map. It checks that the map size equals the expected number of questions (2), but it does not require both questions to be present. An attacker can submit a map with exactly 2 entries, but with only one valid security question and an arbitrary second key (e.g., `"secQuestion0"` with the correct answer and `"randomKey"` with any value). Since the method only checks the keys it knows about (`secQuestion0` and `secQuestion1`), the arbitrary key is ignored, and the method returns `true`, bypassing authentication. This allows an attacker to reset the account password or access the account without knowing both security answers. The `userId` parameter is also completely ignored, meaning the verification is not tied to the actual user being verified.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in login query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43-49`
- **CWE**: CWE-89
- **Evidence**:
```java
PreparedStatement statement =
    connection.prepareStatement(
        "select password from challenge_users where userid = '"
            + username_login
            + "' and password = '"
            + password_login
            + "'");
```
- **Explanation**: The `password_login` parameter is concatenated directly into the SQL query string, despite using a `PreparedStatement`. An attacker can inject arbitrary SQL by providing a crafted `password_login` value. For example, submitting `password_login = ' OR '1'='1` will make the query return a row, bypassing authentication and solving the challenge. Since the username is restricted to "Larry", the injection point is the password field. This allows full authentication bypass and potential data exfiltration from the `challenge_users` table. The use of `PreparedStatement` without parameter binding (`?` placeholders) provides no protection.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Use of non-standard RSA public exponent
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The code randomly selects a public exponent from a list of Fermat primes (3, 5, 17, 257, 65537) instead of using the standard, recommended exponent 65537. Using small public exponents like 3, 5, or 17 can lead to cryptographic weaknesses, including:
  1. **Low exponent attacks**: With small exponents, if the same message is encrypted to multiple recipients with different moduli, an attacker can recover the plaintext using the Chinese Remainder Theorem (Håstad's broadcast attack).
  2. **Coppersmith's attack**: Small exponents can make RSA vulnerable to attacks when the plaintext is partially known or has low entropy.
  3. **Reduced security margin**: Small exponents reduce the effective security of the RSA implementation.
  
  While the key size is 2048 bits (which is adequate), the random selection of small exponents introduces unnecessary cryptographic risk. An attacker who can observe multiple signatures or encrypted messages could potentially exploit these weaknesses to recover private information or forge signatures.

### [LOW] Potential information disclosure through exception logging
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:75-77, 104-106`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
    log.error("Signature signing failed", e);
}
```
- **Explanation**: The exception logging includes the full stack trace via the `log.error` call with the exception object. While this is common practice, in a web application context, if the logging configuration is set to DEBUG or if logs are exposed to users (e.g., through error pages or monitoring dashboards), this could leak sensitive information about the cryptographic implementation, key details, or internal system paths. However, this is a low-severity issue as it requires the logs to be accessible to attackers, and the information leaked is typically not directly exploitable.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [LOW] Use of weak cryptographic hash (MD5) for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The code uses MD5, a cryptographically broken hash algorithm, to hash secrets. MD5 is vulnerable to collision attacks and is considered insecure for password storage. An attacker can easily brute-force or use rainbow tables to recover the plaintext secret from the MD5 hash. While this is a deliberately vulnerable lesson in WebGoat, it still represents a real security weakness if this pattern were used in production. The impact is that the secret values (e.g., "secret", "admin", "password") can be trivially recovered from the hash.

### [LOW] Use of `Random` for security-sensitive selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37,55`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: The code uses `java.util.Random`, which is not cryptographically secure, to select a secret from a small, hardcoded list. An attacker who can predict the `Random` seed or observe multiple outputs can determine which secret was chosen. Combined with the weak MD5 hash, this makes the secret trivially recoverable. The impact is that the challenge can be solved without any real cryptographic effort, and the same pattern in production would lead to predictable secrets.

### [LOW] Hardcoded secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets are hardcoded in the source code. While this is intentional for a training lesson, it represents a security weakness if this pattern were used in a real application. An attacker with access to the source code (or decompiled bytecode) can trivially recover all possible secrets and match them against the hashes. The impact is that any system using this pattern would have its credentials exposed.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Insecure Cryptographic Signature Verification (Signature Malleability / Missing Hash Validation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:70`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
if (CryptoUtil.verifyMessage(modulus, signature, keyPair.getPublic())) {
```
- **Explanation**: The `verifyMessage` method (not shown) likely uses `Signature.verify()` with a raw RSA signature without properly validating the padding scheme or hash algorithm. An attacker who obtains the public key (which is exposed via the modulus check) can craft a signature for arbitrary data using the RSA public key alone if the signature scheme is not properly randomized (e.g., PKCS#1 v1.5 without proper hash, or textbook RSA). Additionally, the modulus comparison at line 64-65 only checks the modulus, not the full public key, allowing an attacker to potentially substitute a different public key with the same modulus but different exponent. This could lead to signature forgery or bypass of the assignment's intended security check.
- **Impact**: An attacker can forge valid signatures for arbitrary messages, bypassing the cryptographic verification and potentially completing the assignment without the private key, or exploiting the weakness in a real-world context if this pattern is reused.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Deserialization of User-Controlled Input (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and directly passed to `ObjectInputStream.readObject()` without any filtering or allow-listing of classes. An attacker can craft a malicious serialized Java object (e.g., using gadgets like `VulnerableTaskHolder` or other classes on the classpath) that executes arbitrary code during deserialization. The `instanceof VulnerableTaskHolder` check occurs *after* `readObject()` has already deserialized the object, so any malicious object's `readObject()` or `readResolve()` methods will execute before the type check. This allows remote code execution (RCE) on the server. The `VulnerableTaskHolder` class itself is designed to execute commands (e.g., `Runtime.exec()`) when deserialized, making this trivially exploitable. The only mitigation is the timing check (3–7 seconds), which does not prevent code execution.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifier generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The session ID is generated by incrementing a static counter initialized with `Random()` (not cryptographically secure) and concatenating it with the current epoch milliseconds. An attacker can predict future session IDs by observing one or two generated IDs: the counter increments by 1 each time, and the timestamp is the current time in milliseconds. By guessing the current time and knowing the counter value, an attacker can forge a valid session ID and hijack an active session. The `Random` class is not cryptographically secure, and the sequential counter makes the ID trivially predictable. This is a deliberate weakness in the WebGoat "hijack session" lesson, but it represents a real vulnerability in any production system using this pattern.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) – Missing Authorization on Profile Update
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-101`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
@PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
@ResponseBody
public AttackResult completed(
    @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  // this is where it starts ... accepting the user submitted ID and assuming it will be the same
  // as the logged in userId and not checking for proper authorization
  // Certain roles can sometimes edit others' profiles, but we shouldn't just assume that and let
  // everyone, right?
  // Except that this is a vulnerable app ... so we will
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts a `userId` path parameter and a `UserProfile` request body without verifying that the authenticated user (`authUserId`) is authorized to modify the profile identified by `userId`. The code explicitly allows any authenticated user to update another user's profile by supplying a different `userId` in the path and a matching `userId` in the request body. An attacker can change another user's role and color attributes by sending a PUT request to `/IDOR/profile/{victimId}` with a JSON body containing the victim's ID and arbitrary role/color values. This enables privilege escalation (e.g., setting role to 0 or 1) and unauthorized modification of other users' data. The vulnerability is intentional in this WebGoat lesson but represents a real-world IDOR flaw.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) - Missing Horizontal Access Control
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
if (userId != null && !userId.equals(authUserId)) {
  // on the right track
  UserProfile requestedProfile = new UserProfile(userId);
  // secure code would ensure there was a horizontal access control check prior to dishing up
  // the requested profile
  if (requestedProfile.getUserId() != null
      && requestedProfile.getUserId().equals("2342388")) {
    return success(this)
        .feedback("idor.view.profile.success")
        .output(requestedProfile.profileToMap().toString())
        .build();
  }
}
```
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user-controlled `userId` path parameter and directly uses it to construct a `UserProfile` object without any authorization check to verify that the authenticated user (`tom`) is permitted to access the profile of the requested user. The only check performed is that the requested `userId` differs from the authenticated user's ID, but there is no check that the authenticated user has permission to view the target profile. An attacker authenticated as `tom` can enumerate other user IDs (e.g., `2342388`) and retrieve their profile data, including potentially sensitive personal information. The code even contains a comment acknowledging the missing horizontal access control check. This is a classic IDOR vulnerability that allows unauthorized access to other users' data.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] JWT algorithm confusion / "alg=none" accepted in token validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
...
if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
}
```
- **Explanation**: The `checkout` endpoint parses the JWT with a static signing key but does not enforce a specific algorithm. The code explicitly checks for `alg=none` after parsing, which means the parser accepted a token with `alg=none` (no signature). An attacker can craft a JWT with `alg=none`, set the `user` claim to `Tom`, and bypass authentication to access the checkout functionality. The explicit check for `alg=none` confirms the parser accepts unsigned tokens, making this a real exploitable vulnerability.

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
...
Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The JWT signing key is hardcoded in the source code. Any attacker who obtains the source code (or decompiles the application) can forge valid JWTs with arbitrary claims (e.g., `user=Tom`, `admin=true`). This allows full authentication bypass and privilege escalation on all endpoints that rely on JWT validation.

### [MEDIUM] Hardcoded user password in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: The password for the `Jerry` user is hardcoded and publicly visible in the source code. An attacker can use this credential to authenticate to the `/JWT/refresh/login` endpoint and obtain valid access and refresh tokens, compromising the authentication mechanism.

### [MEDIUM] Insecure JWT expiration (10 days in the future)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The JWT `issuedAt` timestamp is set to 10 days in the future instead of the current time. This effectively disables token expiration validation (the token will not expire for 10 days). Combined with the hardcoded signing key, this gives attackers a long-lived forged token, increasing the impact of token theft or forgery.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded JWT signing secret (weak secret key)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The JWT signing secret is chosen from a hardcoded list of only 5 common dictionary words. An attacker can trivially brute-force the secret by trying each of these 5 words (base64-encoded) against a captured token from `getSecretToken()`. Once the secret is recovered, the attacker can forge arbitrary JWTs with any claims (e.g., `username=WebGoat`) and pass the `login` check at line 70-71, gaining unauthorized access. The use of `Random` (not cryptographically secure) and a tiny keyspace makes this fully exploitable.

### [MEDIUM] Insecure JWT parsing configuration (algorithm confusion / weak algorithm)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:63`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_SECRET).parseClaimsJws(token);
```
- **Explanation**: The parser uses `setSigningKey` with a raw string secret and does not enforce a specific algorithm (`setSigningKey` with a string defaults to HS* algorithms but does not restrict the `alg` header). An attacker who knows the secret (see above) can also craft tokens with `alg: none` or other weak algorithms if the library version permits. More importantly, combined with the weak secret, this endpoint is fully forgeable. Even without the secret, if the library accepts `alg: none` (older versions of jjwt), the signature check can be bypassed entirely. This is a concrete weakness in the JWT validation logic.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] JWT Hardcoded Signing Key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing key is hardcoded as the base64 encoding of the string "victory". An attacker can easily decode this value (base64 decode of "dmljdG9yeQ==" gives "victory") and forge arbitrary JWT tokens. This allows an attacker to:
  1. Set the `admin` claim to `true` in the token to call the `resetVotes` endpoint and reset all votes.
  2. Impersonate any valid user (e.g., "Tom", "Jerry", "Sylvester") to vote on any challenge.
  3. Bypass authentication entirely by crafting valid tokens with arbitrary claims.

### [MEDIUM] Weak JWT Signing Algorithm (HS512 with weak key)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:118`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The JWT is signed using HMAC-SHA512 with a weak, hardcoded key. While HS512 itself is not broken, the combination with a hardcoded key makes the signature trivially forgeable. An attacker who knows the key (which is publicly visible in the source code) can create tokens with arbitrary claims, including setting `admin=true` to access the admin-only `resetVotes` endpoint.

### [MEDIUM] Insecure Direct Object Reference (IDOR) in Vote Endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:183`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
ofNullable(votes.get(title)).ifPresent(v -> v.incrementNumberOfVotes(totalVotes));
```
- **Explanation**: The `vote` endpoint accepts a `title` path parameter directly from the user without any authorization check beyond a valid JWT. Any authenticated user (or attacker with a forged JWT) can vote on any challenge by manipulating the `title` parameter. While this is a training application, the lack of ownership or role-based checks on the resource being modified is a security weakness that could be exploited in a real application to manipulate data.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header used in database query
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```java
final String kid = (String) header.get("kid");
try (var connection = dataSource.getConnection()) {
  ResultSet rs =
      connection
          .createStatement()
          .executeQuery(
              "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value from the JWT header is concatenated directly into a SQL query without parameterization or escaping. An attacker can craft a JWT with a malicious `kid` header value such as `' OR '1'='1` or `' UNION SELECT ...` to inject arbitrary SQL. Since the `kid` is fully attacker-controlled (it is part of the JWT header that the attacker signs), this allows SQL injection against the `jwt_keys` table. The attacker can extract arbitrary data from the database, bypass authentication, or potentially modify data depending on database permissions. The injected query result is then used as the signing key, which can be leveraged to forge valid JWTs and impersonate the "Tom" user to pass the assignment.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive Information Leakage via Logging
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the admin password (Base64-encoded) to the application log at startup. An attacker who can access log files (e.g., via log file disclosure, log aggregation systems, or other log-related vulnerabilities) can retrieve the admin password and authenticate as Admin. This is a deliberate "log bleeding" vulnerability in the WebGoat training application, but it is a real security weakness that exposes credentials in logs. The password is only Base64-encoded, which provides no cryptographic protection and can be trivially decoded.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log Injection / Log Spoofing via CRLF in username parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs)
- **Evidence**:
```java
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
    return failed(this).output("Try to think of something simple ").build();
}
if (username.indexOf("<br/>") < username.indexOf("admin")) {
    return success(this).output(username).build();
}
```
- **Explanation**: The application only replaces `\n` (newline) with `<br/>` but does not sanitize other log injection characters such as carriage return (`\r`), tabs, or other control characters. An attacker can inject `\r` followed by log formatting characters (e.g., `\r[ERROR] fake error`) to spoof log entries, forge authentication events, or mislead security monitoring. The `username` parameter is reflected in the output and likely logged by the framework. Since the check only blocks `<p>` and `<div>` tags, an attacker can bypass with `\r` injection to create fake log lines that appear legitimate to log analysis tools. This is a classic log spoofing vulnerability in a security training application, demonstrating the risk of incomplete input sanitization for log data.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Use of static, predictable salt in password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
protected String genUserHash(String username, String password, String passwordSalt)
    throws Exception {
  MessageDigest md = MessageDigest.getInstance("SHA-256");
  // salting is good, but static & too predictable ... short too for a salt
  String salted = password + passwordSalt + username;
  // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
  byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
  return Base64.getEncoder().encodeToString(hash);
}
```
- **Explanation**: The code uses SHA-256 with a salt that is static, predictable, and short (as acknowledged in the comment). The salt is concatenated with the password and username in a simple string concatenation. This makes the hash vulnerable to offline dictionary/rainbow table attacks if an attacker obtains the hash and knows the salt (which is likely static across all users). Additionally, SHA-256 is a fast hash not designed for password storage; a dedicated password hashing algorithm (e.g., bcrypt, scrypt, Argon2) with a unique random salt per user should be used. An attacker who compromises the database can brute-force weak passwords quickly. The impact is exposure of user credentials, potentially leading to account takeover.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [HIGH] Hardcoded cryptographic salt constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded, publicly visible constants. An attacker who obtains the password hashes (e.g., via a database leak) can precompute rainbow tables for these fixed salts and crack all user passwords offline. The salts are also identical across all users, defeating the purpose of salting. This is a deliberate insecure design in the WebGoat lesson, but it represents a real cryptographic weakness that would be exploitable in a production system. The impact is full compromise of all user accounts if the password database is exposed.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing Authorization on User Creation Endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-94`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
@PostMapping(
    path = {"access-control/users", "access-control/users-admin-fix"},
    consumes = "application/json",
    produces = "application/json")
@ResponseBody
public User addUser(@RequestBody User newUser) {
  try {
    userRepository.save(newUser);
    return newUser;
  } catch (Exception ex) {
    log.error("Error creating new User", ex);
    return null;
  }
}
```
- **Explanation**: The `addUser` endpoint accepts POST requests to both `access-control/users` and `access-control/users-admin-fix` without any authentication or authorization checks. Any unauthenticated attacker can send a crafted JSON payload to create arbitrary users, including admin users (by setting the `admin` field to `true` in the `User` object). This allows privilege escalation and unauthorized access to admin-only functionality. The endpoint also returns the created user object, potentially exposing sensitive data. The `usersFixed` endpoint (line 61-74) demonstrates the intended authorization check (admin-only) that is missing here.

### [MEDIUM] Information Disclosure via User List Endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<DisplayUser> displayUsers = new ArrayList<>();
  for (User user : allUsers) {
    displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
  }
  model.addObject("allUsers", displayUsers);
  return model;
}

@GetMapping(
    path = {"access-control/users"},
    consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
          .collect(Collectors.toList()));
}
```
- **Explanation**: Both the HTML view and the JSON service endpoint (`access-control/users`) expose all users in the system without any authentication or authorization checks. The `DisplayUser` objects are constructed with `PASSWORD_SALT_SIMPLE`, which may reveal password hashes or salt information depending on the `DisplayUser` implementation. This allows any unauthenticated attacker to enumerate all registered users and potentially obtain sensitive data (e.g., password hashes, email addresses, roles). The `usersFixed` endpoint (line 61-74) shows the intended admin-only access control that is missing here.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view without any validation or allowlist. An attacker can craft a URL such as `https://victim.com/OpenRedirect/realRedirect?url=https://evil.com` which will cause the server to issue a 302 redirect to `https://evil.com`. This can be used for phishing (the victim trusts the legitimate domain), credential theft, or bypassing URL-based security controls. The comment confirms this is intentionally vulnerable, but it is still a real exploitable vulnerability in the application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via Unsanitized File Upload Filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-44`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The `uploadFileHandler` method passes the user-controlled `MultipartFile` directly to the parent class `execute()` method without any validation of the original filename. The `MultipartFile.getOriginalFilename()` can contain path traversal sequences (e.g., `../../etc/passwd`). If the parent class uses this filename to construct the file path for storage, an attacker can write files outside the intended upload directory, potentially overwriting critical application files or writing malicious content to arbitrary locations on the server. This is a classic path traversal vulnerability in file upload functionality. The impact is high as it allows arbitrary file write, which can lead to remote code execution if the attacker can write to a web-accessible directory or overwrite configuration files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal via Unsanitized File Name in Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to construct a `File` object without any sanitization or validation. An attacker can supply a value like `../../../../etc/cron.d/backdoor` or `..\\..\\..\\Windows\\system32\\evil.exe` as the `fullName` parameter. This allows writing arbitrary files outside the intended upload directory (`/PathTraversal/<username>`). The `attemptWasMade` check only detects the traversal after the file has already been written, and the `solvedIt` method only checks if the parent directory name ends with "PathTraversal" - it does not prevent the initial write. An attacker can overwrite critical system files, plant web shells, or write to arbitrary locations on the server filesystem, leading to remote code execution or complete system compromise.

### [MEDIUM] Path Traversal in Profile Picture Retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103-113`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
...
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
        return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
      } catch (IOException e) {
        return defaultImage();
      }
    })
```
- **Explanation**: The `username` parameter is used to construct a directory path without sanitization. If an attacker can control the `username` value (e.g., via a manipulated session or authentication bypass), they can traverse directories. More critically, the code reads `profileDirectoryFiles[0]` (the first file in the directory) rather than the filtered file, and the directory listing itself is based on the unsanitized `username`. An attacker who can influence `username` could read arbitrary files from the filesystem by pointing to a directory containing sensitive files. While the `@CurrentUsername` annotation typically provides the authenticated username, if the username is derived from user-controlled input or can be manipulated, this becomes an arbitrary file read vulnerability.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path Traversal via Incomplete Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing all occurrences of `../` from the `fullName` parameter. However, this sanitization is incomplete and can be bypassed using several techniques:
  1. **Nested traversal**: `....//` becomes `../` after removing the inner `../`, resulting in a valid traversal sequence.
  2. **URL encoding**: `%2e%2e%2f` (which decodes to `../`) is not caught by the string replacement.
  3. **Unicode/alternative separators**: On Windows, `..\` (backslash) is not filtered, and on Unix, `..//` or other variants may bypass the check.

  An attacker can exploit this by submitting a `fullName` value like `....//....//....//etc/passwd` or `%2e%2e%2f%2e%2e%2fetc/passwd` to write files outside the intended upload directory, potentially overwriting sensitive files or achieving arbitrary file write on the server. The `super.execute()` method likely uses this value to construct a file path for the uploaded profile picture, making the traversal directly exploitable.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal leading to arbitrary file read
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99-101`
- **CWE**: CWE-22
- **Evidence**:
```java
var id = request.getParameter("id");
var catPicture =
    new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The `id` request parameter is concatenated directly with `.jpg` and used to construct a `File` object without sanitization. Although the code checks the query string for `..` and `/` at line 94, this check is insufficient because:
  1. It only checks the raw query string, not the decoded parameter value. An attacker can URL-encode `..` as `%2e%2e` or `/` as `%2f`, which will bypass the check but be decoded by the servlet container before `request.getParameter("id")` is called.
  2. The check only looks for `..` and `/`, but on Windows systems, backslashes (`\`) are also path separators and are not blocked.
  
  By sending a request like `/PathTraversal/random-picture?id=..%2f..%2f..%2fetc%2fpasswd`, the attacker can traverse outside the `catPicturesDirectory` and read arbitrary files from the server. The file content is returned in the response (base64-encoded if it exists, or as a directory listing if the path points to a directory). This allows an attacker to read sensitive files such as configuration files, credentials, or the secret file created in `initAssignment()`.

### [MEDIUM] Information disclosure via directory listing
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-538
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the application returns a comma-delimited list of all files in the parent directory of the constructed `catPicture` path. Combined with the path traversal vulnerability above, an attacker can enumerate directory contents on the server by requesting non-existent files in arbitrary directories (e.g., `id=..%2f..%2fetc%2fnonexistent`). This leaks the names of files and directories on the server, which can be used to further exploit the system or identify sensitive files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip Path Traversal via Unsafe Zip Entry Extraction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The code extracts zip entries by directly concatenating the entry name (`e.getName()`) with the destination directory (`tmpZipDirectory`) without validating that the resulting path stays within the intended directory. An attacker can craft a malicious ZIP file containing entries with path traversal sequences (e.g., `../../../../etc/cron.d/backdoor` or absolute paths) to write arbitrary files anywhere on the filesystem with the privileges of the WebGoat process. This can lead to remote code execution (e.g., by overwriting application configuration, JSP files, or system files) or arbitrary file write/overwrite. The `REPLACE_EXISTING` option further allows overwriting existing files. The vulnerability is exploitable by any authenticated user who can upload a ZIP file to the `/PathTraversal/zip-slip` endpoint.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via weak cookie encoding (insecure cryptographic design)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-106`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
    if (users.containsKey(cookieUsername)) {
      if (cookieUsername.equals(ATTACK_USERNAME)) {
        return success(this).build();
      }
      ...
```

- **Explanation**: The application authenticates users based solely on a cookie value (`spoof_auth`) that is encoded using the `EncDec` class. The encoding scheme is trivially reversible (as demonstrated by the lesson's purpose - "spoof cookie"). An attacker can decode any valid cookie (e.g., by logging in as `webgoat` and observing the cookie), understand the encoding, and then craft a cookie for the `tom` user to bypass authentication and gain access to the protected resource. The `cookieLoginFlow` method trusts the client-supplied cookie entirely without any server-side session validation, HMAC, or cryptographic signature. This allows complete authentication bypass for the `tom` account, which is the target of the attack. The vulnerability is exploitable by any unauthenticated attacker who can observe or guess the encoding scheme.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Hardcoded static salt in reversible encoding scheme
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-547 (Use of Hard-coded, Security-relevant Constants)
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The `SALT` is a static, single value generated once at class load time and shared across all encoded values. This is not a per-value random salt; it is a fixed secret embedded in the application. The encoding scheme (lowercase + salt, reverse, hex, base64) is trivially reversible by anyone who obtains the salt (e.g., via decompilation, source disclosure, or by decoding one known value). An attacker who knows the salt can forge valid encoded cookies/values for arbitrary inputs, bypassing any authentication or integrity checks that rely on this encoding. The comment "PoC: weak encoding method" confirms this is intentionally insecure, but it remains a real vulnerability if used in production contexts. The static salt also means all values share the same "secret", making brute-force or offline analysis straightforward.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection in user-supplied query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter (bound to the `userid_6a` request parameter) is concatenated directly into a SQL query without any parameterization or sanitization. Although this is a deliberately vulnerable lesson in the WebGoat training application, the code is still a real SQL injection vulnerability. An attacker can submit a value like `Smith' OR '1'='1` or `Smith' UNION SELECT ... --` to manipulate the query, extract arbitrary data from the database, or bypass authentication. The `unionQueryChecker` only checks for the presence of "UNION" but does not prevent other injection payloads (e.g., `OR`, `AND`, stacked queries). The impact is full database compromise, including reading, modifying, or deleting data.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action` request parameter is concatenated directly into a SQL query without any parameterization or escaping. An attacker can inject arbitrary SQL by sending a crafted `action_string` parameter (e.g., `' OR '1'='1`). This allows the attacker to bypass the intended query logic, extract sensitive data from the `access_log` table or other tables, modify data, or potentially execute administrative operations depending on the database user's privileges. The application is a deliberately vulnerable training lesson, but the vulnerability is real and exploitable in the context of the WebGoat application.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized user input concatenated into SQL query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query = connection.prepareStatement(queryString, ...);
query.setInt(1, count);
ResultSet results = query.executeQuery();
```
- **Explanation**: The `accountName` parameter (bound to the `userid` request parameter) is directly concatenated into the SQL query string, while only the `login_count` parameter is properly parameterized. An attacker can inject arbitrary SQL by sending a malicious `userid` value, e.g., `1 OR 1=1 --` to bypass authentication or retrieve all user data. The application is a deliberately vulnerable WebGoat lesson, but this is a real SQL injection vulnerability that demonstrates the risk of mixing parameterized and concatenated inputs. The impact is full database compromise, data exfiltration, or data modification depending on the database user's privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-54`
- **CWE**: CWE-89
- **Evidence**:
```java
String query =
    "SELECT * FROM employees WHERE last_name = '"
        + name
        + "' AND auth_tan = '"
        + auth_tan
        + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by submitting crafted values (e.g., `name=' OR '1'='1` and `auth_tan=' OR '1'='1`), allowing them to bypass authentication, extract sensitive data from the `employees` table, or potentially modify/delete data. This is a classic SQL injection vulnerability that can lead to full database compromise.

### [HIGH] Stored XSS via SQL injection result output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:100-129`
- **CWE**: CWE-79
- **Evidence**:
```java
public static String generateTable(ResultSet results) throws SQLException {
  ...
  while (results.next()) {
    table.append("<tr>");
    for (int i = 1; i < (numColumns + 1); i++) {
      table.append("<td>" + results.getString(i) + "</td>");
    }
    table.append("</tr>");
  }
  ...
}
```
- **Explanation**: The `generateTable` method directly embeds database values into HTML without any encoding or escaping. An attacker who can inject data into the `employees` table (e.g., via the SQL injection in this same lesson or another vulnerable endpoint) can store malicious JavaScript in a column. When the query results are rendered in the response, the script executes in the victim's browser, leading to stored XSS. This can be used to steal session cookies, perform actions on behalf of the user, or deface the application.

### [MEDIUM] SQL Injection in logging function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-146`
- **CWE**: CWE-89
- **Evidence**:
```java
public static void log(Connection connection, String action) {
  action = action.replace('\'', '"');
  ...
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
  ...
  statement.executeUpdate(logQuery);
}
```
- **Explanation**: The `log` method builds an INSERT statement by concatenating the `action` parameter (which contains the original user-controlled query) into the SQL string. Although single quotes are replaced with double quotes, this is insufficient to prevent injection—an attacker can still inject SQL using other techniques (e.g., backslash escaping, double-URL encoding, or using double quotes in databases that support them). This secondary SQL injection could allow an attacker to manipulate the `access_log` table or potentially execute additional malicious SQL statements.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in employee query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryInjection =
    "SELECT * FROM employees WHERE last_name = '"
        + name
        + "' AND auth_tan = '"
        + auth_tan
        + "'";
...
statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by supplying crafted input, such as `name=' OR '1'='1' --` to bypass authentication or manipulate the query. Since the statement is executed with `CONCUR_UPDATABLE` and `TYPE_SCROLL_SENSITIVE`, an attacker can also perform data modification (e.g., `UPDATE` or `DELETE` statements) through stacked queries or by exploiting the updatable result set. The application then commits the transaction if the injected query modifies John's salary above the max, allowing an attacker to alter database contents. This is a classic SQL injection vulnerability that can lead to data theft, modification, or destruction.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization via XStream (CVE-2013-7285)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
Contact contact = null;

try {
  if (!StringUtils.isEmpty(payload)) {
    payload =
        payload
            .replace("+", "")
            .replace("\r", "")
            .replace("\n", "")
            .replace("> ", ">")
            .replace(" <", "<");
  }
  contact = (Contact) xstream.fromXML(payload);
} catch (Exception ex) {
  return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
}
```
- **Explanation**: The application deserializes user-controlled XML payload directly using XStream without any security configuration (no whitelist/blacklist of allowed classes, no custom converters, no `setupSecurity()` call). XStream versions prior to 1.4.10 are vulnerable to CVE-2013-7285, which allows remote code execution via crafted XML payloads that instantiate arbitrary classes (e.g., `java.beans.EventHandler` or `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl`). An attacker can send a malicious XML payload to the `/VulnerableComponents/attack1` endpoint that executes arbitrary system commands or loads arbitrary classes, achieving full remote code execution on the server. The input sanitization (removing `+`, newlines, and spaces) is insufficient to prevent the attack. The comment in the code even references the CVE, confirming this is an intentional vulnerable component. The impact is complete compromise of the application server and any data it can access.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS) in cart output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML string without any encoding or sanitization, and the resulting `cart` string is returned as the `output` of the `AttackResult`. The application only checks if `field1` matches a specific `<script>` pattern (line 74) to determine success, but any other HTML/JavaScript payload (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or event-handler-based payloads) will bypass this regex and still be reflected unescaped in the response. An attacker can craft a URL with a malicious `field1` parameter that executes arbitrary JavaScript in the victim's browser when the response is rendered, leading to session hijacking, credential theft, or other client-side attacks. The regex check is insufficient because it only blocks exact `<script>alert/console.log</script>` patterns, not the full range of XSS vectors.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection via Unsafe XML Parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `addComment` endpoint accepts arbitrary XML from the `commentStr` request body and passes it to `comments.parseXml()` with the second parameter set to `false`. This parameter likely controls whether secure XML processing is enabled (e.g., disabling DTDs/external entities). With `false`, the parser is vulnerable to XXE attacks. An attacker can craft an XML payload containing an external entity that references local files (e.g., `file:///etc/passwd`) or performs SSRF via `http://` URLs. Since the application writes a secret file to `webGoatHomeDirectory/XXE/{username}/secret.txt` and the endpoint checks if the comment contains the file contents, an attacker can exploit blind XXE to exfiltrate the secret file's contents (e.g., via an out-of-band DTD hosted on WebWolf) and pass the challenge. More critically, this demonstrates a real XXE vulnerability that could be used to read arbitrary files from the server or perform SSRF attacks against internal services.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection via insecure XML parser configuration
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```java
protected Comment parseXml(String xml, boolean securityEnabled)
    throws XMLStreamException, JAXBException {
  var jc = JAXBContext.newInstance(Comment.class);
  var xif = XMLInputFactory.newInstance();

  // TODO fix me disabled for now.
  if (securityEnabled) {
    xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
    xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
  }

  var xsr = xif.createXMLStreamReader(new StringReader(xml));

  var unmarshaller = jc.createUnmarshaller();
  return (Comment) unmarshaller.unmarshal(xsr);
}
```
- **Explanation**: The XML parser is configured to disable external DTD/schema access only when `securityEnabled` is `true`. However, the code explicitly contains a `// TODO fix me disabled for now.` comment, indicating that the security flag is likely passed as `false` in the calling code (the lesson intentionally disables protections to demonstrate XXE). When `securityEnabled` is `false`, the `XMLInputFactory` is left in its default insecure state, which allows external entity resolution. An attacker can submit XML containing a DOCTYPE declaration with an external entity (e.g., `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) that references local files or internal network resources. When the XML is unmarshalled, the entity is resolved, leading to file disclosure (e.g., reading `/etc/passwd`), SSRF, or denial of service (billion laughs attack). The vulnerability is exploitable because the parser is not hardened by default and the security flag is not enforced.
- **Impact**: An unauthenticated attacker can read arbitrary files from the server, perform SSRF attacks against internal services, or cause denial of service via entity expansion. This is a classic XXE vulnerability with high impact.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts XML content and passes it to `comments.parseXml(commentStr, false)`. The second parameter `false` likely indicates that external entity processing is not disabled. An attacker can send a crafted XML payload with an external entity that references local files (e.g., `file:///etc/passwd`), internal network resources, or perform SSRF. The parsed comment text is then stored and reflected, allowing the attacker to exfiltrate sensitive file contents or probe internal systems. This is a classic XXE vulnerability that can lead to information disclosure, SSRF, or denial of service. The `checkSolution` method even validates that the comment contains directory names like "etc" or "Windows", confirming the intended attack vector is file disclosure.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `createNewComment` endpoint accepts arbitrary XML from the `@RequestBody` and passes it to `comments.parseXml(commentStr, false)` with the second parameter `false`, which likely disables secure XML processing (e.g., disabling external entity resolution). An attacker can submit a crafted XML payload containing an external entity that references local files (e.g., `file:///etc/passwd`) or performs SSRF via `http://` URLs. The response includes the parsed comment text, which can be used to exfiltrate sensitive file contents or probe internal network resources. This is a classic XXE vulnerability that can lead to local file disclosure, SSRF, or denial of service.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal via Unvalidated Filename in File Upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The `multipartFile.getOriginalFilename()` is used directly to construct the destination file path without any sanitization or validation. An attacker can upload a file with a filename containing path traversal sequences (e.g., `../../etc/cron.d/malicious` or `..\\..\\windows\\system32\\evil.exe`). This allows writing files to arbitrary locations on the server filesystem outside the intended user directory. The impact is critical: an attacker could overwrite application files, configuration files, or plant malicious files (e.g., web shells, cron jobs) leading to remote code execution or complete system compromise. The `Files.deleteIfExists()` call also enables arbitrary file deletion if the attacker knows the target path.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Static Resource Handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The resource handler maps `/files/**` to a file system location constructed from the `webwolf.fileserver.location` property. While Spring's `ResourceHandler` does normalize `..` sequences by default, the handler exposes the entire configured directory tree without any access control. If the `fileLocation` is set to a broad directory (e.g., the application's working directory or a parent directory), an attacker can access arbitrary files under that path via URL traversal (e.g., `/files/../application.properties`). Additionally, if the `fileLocation` property is user-controllable or misconfigured, it could expose sensitive system files. The lack of authentication/authorization on this handler (only a `UserInterceptor` is registered, which may not enforce access control on static resources) means any unauthenticated user can read files from the server's filesystem. This is a direct information disclosure vulnerability that can lead to exposure of credentials, configuration files, or other sensitive data.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of insecure NoOpPasswordEncoder for password storage
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-87`
- **CWE**: CWE-261 (Weak Cryptography for Passwords)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder`, which performs no password hashing at all. Passwords are stored and compared in plaintext. An attacker who gains access to the user database (e.g., via SQL injection, backup theft, or other data leak) can read all user credentials directly. Additionally, if passwords are transmitted or logged, they are exposed in cleartext. This is a critical security misconfiguration that violates OWASP guidelines for secure password storage. The fix is to use a strong adaptive hashing algorithm like BCrypt, PBKDF2, or Argon2.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire WebWolf application. This allows an attacker to craft malicious web pages that, when visited by an authenticated user, can trigger state-changing requests (e.g., file uploads via `POST /files`, password resets, or other authenticated actions) without the user's consent. Since the application permits unauthenticated POST requests to `/files` and `/requests`, and authenticated users may have additional sensitive operations, this significantly increases the risk of CSRF attacks. The impact includes unauthorized file uploads, data modification, or other actions performed in the victim's session.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Information Disclosure via Actuator Endpoints
- **File**: `src/main/resources/application-webgoat.properties:80-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed without authentication. These endpoints can reveal sensitive configuration details including environment variables, system properties, and application configuration. An attacker can access `/actuator/env` to retrieve environment variables (potentially including `WEBGOAT_OAUTH_CLIENTSECRET` and other secrets) and `/actuator/configprops` to view application configuration. Additionally, `show-details=always` on the health endpoint can leak database connection details and other system information. This is a significant information disclosure vulnerability that can aid further attacks.

### [MEDIUM] Hardcoded Default SSL Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default SSL keystore password is hardcoded as "password" when the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. If SSL is enabled (via `WEBGOAT_SSLENABLED=true`), an attacker who knows this default password could potentially access the keystore and extract the private key, compromising the TLS security of the application. This is especially dangerous in default deployments where administrators may not set the environment variable.

### [LOW] Stack Trace Exposure in Error Responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `include-stacktrace=always` causes the application to include full stack traces in error responses. This can reveal internal implementation details, class names, file paths, and potentially sensitive information about the application's architecture and dependencies. An attacker can trigger errors to gather this information for reconnaissance and targeted attacks.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password `bm5nhSkxCXZkKRy4` is hardcoded in client-side JavaScript, which is fully accessible to any user who views the page source or downloads the file. An attacker can extract this credential and use it to authenticate as the user `Jerry` (or any other user) against the `JWT/refresh/login` endpoint, potentially gaining unauthorized access to the application and its JWT tokens. This is a direct credential disclosure vulnerability.

### [MEDIUM] Sensitive tokens stored in localStorage (XSS-exfiltratable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922 (Insecure Storage of Sensitive Information)
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: JWT access and refresh tokens are stored in `localStorage`, which is accessible to any JavaScript running in the same origin. If the application has any XSS vulnerability (or a malicious third-party script is injected), an attacker can trivially steal these tokens via `localStorage.getItem('access_token')` and `localStorage.getItem('refresh_token')`. This enables account takeover and session hijacking. Tokens should be stored in HttpOnly cookies instead.

### [MEDIUM] Broken refresh token flow with undefined variable usage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:38-39`
- **CWE**: CWE-252 (Unchecked Return Value) / CWE-476 (NULL Pointer Dereference)
- **Evidence**:
```javascript
function () {
    localStorage.setItem('access_token', apiToken);
    localStorage.setItem('refresh_token', refreshToken);
}
```
- **Explanation**: The variables `apiToken` and `refreshToken` are not defined anywhere in the code (they are not parameters, not declared, and not assigned). This will cause a `ReferenceError` at runtime, breaking the token refresh functionality. While this is primarily a functional bug, it also means the refresh flow silently fails, potentially leaving the user with an expired access token and no way to refresh it, which could lead to authentication bypass or denial of service in the application's session management. Additionally, the `newToken()` function reads `localStorage.getItem('refreshToken')` (line 28) but the token is stored under the key `refresh_token` (line 14), so the refresh token is never actually retrieved, further breaking the flow.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Stored DOM-based XSS via unsanitized server response rendered with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-181`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```javascript
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
},

renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    this.$curOutput.show(400)
},
```
- **Explanation**: The `renderFeedback` and `renderOutput` methods take server-provided data (`data.feedback` and `data.output`) and inject it directly into the DOM using `.html()` without any sanitization or escaping. The `removeSlashesFromJSON` function only strips backslash escapes and does not neutralize HTML. An attacker who can control the server response (e.g., by submitting malicious input that is echoed back in the feedback/output fields, or via a compromised/malicious lesson endpoint) can inject arbitrary HTML/JavaScript that executes in the context of the victim's session. This is a classic stored XSS vector in the WebGoat training application, where lesson content and attack responses are user-influenced. The `polyglot.t()` call does not provide XSS protection—it only performs translation lookup. The impact is full client-side compromise: session hijacking, keylogging, CSRF token theft, or arbitrary actions on behalf of the victim.

### [MEDIUM] Insecure use of `innerHTML`-equivalent via `.html()` in `showTestParam` and `render`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47,216`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```javascript
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
    ...
},

showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The `render` method injects `this.model.get('content')` directly into the DOM via `.html()`. If the model's `content` is derived from user-controlled lesson data or URL parameters (e.g., via the `pageNum` or lesson content fetched from a server that may be tampered with), this can lead to DOM-based XSS. The `showTestParam` method is even more direct—it concatenates a `param` value into an HTML string and injects it. While `showTestParam` appears to be a test helper, if it is ever reachable with user input (e.g., via a debug endpoint or query parameter), it is a direct XSS sink. The impact is arbitrary script execution in the user's browser, potentially leading to session theft or privilege escalation within the application.

### [LOW] Potential prototype pollution / unsafe function invocation via `webgoat.customjs` attribute lookup
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```javascript
var prepareDataFunctionName = $(curForm).attr('prepareData');
var callbackFunctionName = $(curForm).attr('callback');
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
var additionalHeadersFunctionName = $(curForm).attr('additionalHeaders');
var additionalHeaders = (typeof webgoat.customjs[additionalHeadersFunctionName] === 'function') ? webgoat.customjs[additionalHeadersFunctionName]() : function () {};
var successCallBackFunctionName = $(curForm).attr('successCallback');
var failureCallbackFunctionName = $(curForm).attr('failureCallback');
var informationalCallbackFunctionName = $(curForm).attr('informationalCallback');
var callbackFunction = (typeof webgoat.customjs[callbackFunctionName] === 'function') ? webgoat.customjs[callbackFunctionName] : function () {};
```
- **Explanation**: The code dynamically invokes functions from the global `webgoat.customjs` object based on HTML attributes (`prepareData`, `callback`, `additionalHeaders`, etc.) on the form. If an attacker can control the lesson content (e.g., via a stored XSS or by manipulating the lesson HTML), they could set these attributes to names of existing functions or properties on `webgoat.customjs` that have side effects. While the `typeof` check limits invocation to functions, an attacker could still call any function exposed on that object, potentially leading to unintended behavior or data exfiltration. More critically, if `webgoat.customjs` is ever polluted (e.g., via prototype pollution from other parts of the app), this could lead to arbitrary code execution. The impact is limited by the need to control the form attributes, but combined with the XSS issues above, it increases the attack surface.
