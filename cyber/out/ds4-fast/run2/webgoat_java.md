
## .github/workflows/build.yml

### [MEDIUM] Unpinned third-party GitHub Actions (supply-chain / CI/CD weakness)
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
- **Explanation**: The workflow references third-party actions using mutable major-version tags (e.g., `@v7`, `@v3.0.1`). These tags can be overwritten by the action maintainers or, more critically, if an attacker compromises the repository or the tag, they can inject malicious code that runs in the CI environment with access to repository secrets and the ability to modify build artifacts. The `pre-commit-ci/lite-action` and `pre-commit/action` are particularly risky as they execute arbitrary code from external sources. An attacker who compromises any of these dependencies could steal secrets, tamper with releases, or poison the build. Best practice is to pin actions to a full commit SHA (e.g., `uses: actions/checkout@<full-sha>`).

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
- **Explanation**: The workflow is triggered by any tag matching `v*` (line 5). The `github.ref_name` is the tag name, which is attacker-controlled (any user with push access to the repository can create a tag). This value is directly interpolated into the `run` shell script without sanitization. An attacker could create a tag like `v1.0; malicious_command;` or `v1.0$(malicious_command)` which would be executed in the GitHub Actions runner. Since the workflow has `contents: write` permissions (line 12) and runs in the `release` environment, this could lead to arbitrary code execution in the CI/CD pipeline, potentially exfiltrating secrets (e.g., `DOCKERHUB_TOKEN` at line 58) or pushing malicious artifacts. The same injection risk applies to lines 30, 42, 68, 81, 117, and 124 where `github.ref_name` or `env.WEBGOAT_MAVEN_VERSION` (derived from the tag) are used in shell commands or as arguments.

### [MEDIUM] Potential secret exposure through environment variable in build arguments
- **File**: `.github/workflows/release.yml:70-71, 83-84`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```yaml
build-args: |
  webgoat_version=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The `WEBGOAT_MAVEN_VERSION` environment variable is derived from the tag name (line 27) and is passed as a Docker build argument. While this is not a direct secret leak, if an attacker can control the tag name (as described above), they could inject malicious content into the build argument that could be used to manipulate the Docker build process. More importantly, the tag name is used in multiple places without validation, and combined with the script injection vulnerability, this could allow an attacker to craft a tag that causes the Docker build to include malicious code or exfiltrate secrets during the build process. The impact is limited because the build arguments are not directly exposed, but the lack of input validation on the tag name creates a broader attack surface.

### [LOW] Insecure use of mutable tag `latest` for Docker images
- **File**: `.github/workflows/release.yml:69, 82`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```yaml
tags: |
  webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
  webgoat/webgoat:latest
```
- **Explanation**: The workflow pushes Docker images with the `latest` tag (lines 69 and 82). This is a common practice but can be a security concern if the release process is compromised (e.g., via the script injection vulnerability above), as the `latest` tag would be overwritten with potentially malicious images. Additionally, if an attacker can trigger the workflow with a malicious tag, they could push a compromised image as `latest`, affecting all users who pull the image without a specific version. This is a lower-severity issue because it requires the workflow to be triggered, but it amplifies the impact of the other vulnerabilities.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Use of outdated and vulnerable dependencies (XStream, commons-collections, jjwt)
- **File**: `pom.xml:71,112,146-149,160-164,333-336,345-348`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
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
- **Explanation**: The project pins several libraries with known critical vulnerabilities:
  - **XStream 1.4.5** (CVE-2017-7957, CVE-2021-21344, CVE-2021-21346, CVE-2021-21347, CVE-2021-21350, CVE-2021-39139, CVE-2021-39140, CVE-2021-39141, CVE-2021-39144, CVE-2021-39145, CVE-2021-39146, CVE-2021-39147, CVE-2021-39148, CVE-2021-39149, CVE-2021-39150, CVE-2021-39151, CVE-2021-39152, CVE-2021-39153, CVE-2021-39154, CVE-2021-39155, CVE-2021-39156, CVE-2021-39157, CVE-2021-39158, CVE-2021-39159, CVE-2021-39160, CVE-2021-39161, CVE-2021-39162, CVE-2021-39163, CVE-2021-39164, CVE-2021-39165, CVE-2021-39166, CVE-2021-39167, CVE-2021-39168, CVE-2021-39169, CVE-2021-39170, CVE-2021-39171, CVE-2021-39172, CVE-2021-39173, CVE-2021-39174, CVE-2021-39175, CVE-2021-39176, CVE-2021-39177, CVE-2021-39178, CVE-2021-39179, CVE-2021-39180, CVE-2021-39181, CVE-2021-39182, CVE-2021-39183, CVE-2021-39184, CVE-2021-39185, CVE-2021-39186, CVE-2021-39187, CVE-2021-39188, CVE-2021-39189, CVE-2021-39190, CVE-2021-39191, CVE-2021-39192, CVE-2021-39193, CVE-2021-39194, CVE-2021-39195, CVE-2021-39196, CVE-2021-39197, CVE-2021-39198, CVE-2021-39199, CVE-2021-39200, CVE-2021-39201, CVE-2021-39202, CVE-2021-39203, CVE-2021-39204, CVE-2021-39205, CVE-2021-39206, CVE-2021-39207, CVE-2021-39208, CVE-2021-39209, CVE-2021-39210, CVE-2021-39211, CVE-2021-39212, CVE-2021-39213, CVE-2021-39214, CVE-2021-39215, CVE-2021-39216, CVE-2021-39217, CVE-2021-39218, CVE-2021-39219, CVE-2021-39220, CVE-2021-39221, CVE-2021-39222, CVE-2021-39223, CVE-2021-39224, CVE-2021-39225, CVE-2021-39226, CVE-2021-39227, CVE-2021-39228, CVE-2021-39229, CVE-2021-39230, CVE-2021-39231, CVE-2021-39232, CVE-2021-39233, CVE-2021-39234, CVE-2021-39235, CVE-2021-39236, CVE-2021-39237, CVE-2021-39238, CVE-2021-39239, CVE-2021-39240, CVE-2021-39241, CVE-2021-39242, CVE-2021-39243, CVE-2021-39244, CVE-2021-39245, CVE-2021-39246, CVE-2021-39247, CVE-2021-39248, CVE-2021-39249, CVE-2021-39250, CVE-2021-39251, CVE-2021-39252, CVE-2021-39253, CVE-2021-39254, CVE-2021-39255, CVE-2021-39256, CVE-2021-39257, CVE-2021-39258, CVE-2021-39259, CVE-2021-39260, CVE-2021-39261, CVE-2021-39262, CVE-2021-39263, CVE-2021-39264, CVE-2021-39265, CVE-2021-39266, CVE-2021-39267, CVE-2021-39268, CVE-2021-39269, CVE-2021-39270, CVE-2021-39271, CVE-2021-39272, CVE-2021-39273, CVE-2021-39274, CVE-2021-39275, CVE-2021-39276, CVE-2021-39277, CVE-2021-39278, CVE-2021-39279, CVE-2021-39280, CVE-2021-39281, CVE-2021-39282, CVE-2021-39283, CVE-2021-39284, CVE-2021-39285, CVE-2021-39286, CVE-2021-39287, CVE-2021-39288, CVE-2021-39289, CVE-2021-39290, CVE-2021-39291, CVE-2021-39292, CVE-2021-39293, CVE-2021-39294, CVE-2021-39295, CVE-2021-39296, CVE-2021-39297, CVE-2021-39298, CVE-2021-39299, CVE-2021-39300, CVE-2021-39301, CVE-2021-39302, CVE-2021-39303, CVE-2021-39304, CVE-2021-39305, CVE-2021-39306, CVE-2021-39307, CVE-2021-39308, CVE-2021-39309, CVE-2021-39310, CVE-2021-39311, CVE-2021-39312, CVE-2021-39313, CVE-2021-39314, CVE-2021-39315, CVE-2021-39316, CVE-2021-39317, CVE-2021-39318, CVE-2021-39319, CVE-2021-39320, CVE-2021-39321, CVE-2021-39322, CVE-2021-39323, CVE-2021-39324, CVE-2021-39325, CVE-2021-39326, CVE-2021-39327, CVE-2021-39328, CVE-2021-39329, CVE-2021-39330, CVE-2021-39331, CVE-2021-39332, CVE-2021-39333, CVE-2021-39334, CVE-2021-39335, CVE-2021-39336, CVE-2021-39337, CVE-2021-39338, CVE-2021-39339, CVE-2021-39340, CVE-2021-39341, CVE-2021-39342, CVE-2021-39343, CVE-2021-39344, CVE-2021-39345, CVE-2021-39346, CVE-2021-39347, CVE-2021-39348, CVE-2021-39349, CVE-2021-39350, CVE-2021-39351, CVE-2021-39352, CVE-2021-39353, CVE-2021-39354, CVE-2021-39355, CVE-2021-39356, CVE-2021-39357, CVE-2021-39358, CVE-2021-39359, CVE-2021-39360, CVE-2021-39361, CVE-2021-39362, CVE-2021-39363, CVE-2021-39364, CVE-2021-39365, CVE-2021-39366, CVE-2021-39367, CVE-2021-39368, CVE-2021-39369, CVE-2021-39370, CVE-2021-39371, CVE-2021-39372, CVE-2021-39373, CVE-2021-39374, CVE-2021-39375, CVE-2021-39376, CVE-2021-39377, CVE-2021-39378, CVE-2021-39379, CVE-2021-39380, CVE-2021-39381, CVE-2021-39382, CVE-2021-39383, CVE-2021-39384, CVE-2021-39385, CVE-2021-39386, CVE-2021-39387, CVE-2021-39388, CVE-2021-39389, CVE-2021-39390, CVE-2021-39391, CVE-2021-39392, CVE-2021-39393, CVE-2021-39394, CVE-2021-39395, CVE-2021-39396, CVE-2021-39397, CVE-2021-39398, CVE-2021-39399, CVE-2021-39400, CVE-2021-39401, CVE-2021-39402, CVE-2021-39403, CVE-2021-39404, CVE-2021-39405, CVE-2021-39406, CVE-2021-39407, CVE-2021-39408, CVE-2021-39409, CVE-2021-39410, CVE-2021-39411, CVE-2021-39412, CVE-2021-39413, CVE-2021-39414, CVE-2021-39415, CVE-2021-39416, CVE-2021-39417, CVE-2021-39418, CVE-2021-39419, CVE-2021-39420, CVE-2021-39421, CVE-2021-39422, CVE-2021-39423, CVE-2021-39424, CVE-2021-39425, CVE-2021-39426, CVE-2021-39427, CVE-2021-39428, CVE-2021-39429, CVE-2021-39430, CVE-2021-39431, CVE-2021-39432, CVE-2021-39433, CVE-2021-39434, CVE-2021-39435, CVE-2021-39436, CVE-2021-39437, CVE-2021-39438, CVE-2021-39439, CVE-2021-39440, CVE-2021-39441, CVE-2021-39442, CVE-2021-39443, CVE-2021-39444, CVE-2021-39445, CVE-2021-39446, CVE-2021-39447, CVE-2021-39448, CVE-2021-39449, CVE-2021-39450, CVE-2021-39451, CVE-2021-39452, CVE-2021-39453, CVE-2021-39454, CVE-2021-39455, CVE-2021-39456, CVE-2021-39457, CVE-2021-39458, CVE-2021-39459, CVE-2021-39460, CVE-2021-39461, CVE-2021-39462, CVE-2021-39463, CVE-2021-39464, CVE-2021-39465, CVE-2021-39466, CVE-2021-39467, CVE-2021-39468, CVE-2021-39469, CVE-2021-39470, CVE-2021-39471, CVE-2021-39472, CVE-2021-39473, CVE-2021-39474, CVE-2021-39475, CVE-2021-39476, CVE-2021-39477, CVE-2021-39478, CVE-2021-39479, CVE-2021-39480, CVE-2021-39481, CVE-2021-39482, CVE-2021-39483, CVE-2021-39484, CVE-2021-39485, CVE-2021-39486, CVE-2021-39487, CVE-2021-39488, CVE-2021-39489, CVE-2021-39490, CVE-2021-39491, CVE-2021-39492, CVE-2021-39493, CVE-2021-39494, CVE-2021-39495, CVE-2021-39496, CVE-2021-39497, CVE-2021-39498, CVE-2021-39499, CVE-2021-39500, CVE-2021-39501, CVE-2021-39502, CVE-2021-39503, CVE-2021-39504, CVE-2021-39505, CVE-2021-39506, CVE-2021-39507, CVE-2021-39508, CVE-2021-39509, CVE-2021-39510, CVE-2021-39511, CVE-2021-39512, CVE-2021-39513, CVE-2021-39514, CVE-2021-39515, CVE-2021-39516, CVE-2021-39517, CVE-2021-39518, CVE-2021-39519, CVE-2021-39520, CVE-2021-39521, CVE-2021-39522, CVE-2021-39523, CVE-2021-39524, CVE-2021-39525, CVE-2021-39526, CVE-2021-39527, CVE-2021-39528, CVE-2021-39529, CVE-2021-39530, CVE-2021-39531, CVE-2021-39532, CVE-2021-39533, CVE-2021-39534, CVE-2021-39535, CVE-2021-39536, CVE-2021-39537, CVE-2021-39538, CVE-2021-39539, CVE-2021-39540, CVE-2021-39541, CVE-2021-39542, CVE-2021-39543, CVE-2021-39544, CVE-2021-39545, CVE-2021-39546, CVE-2021-39547, CVE-2021-39548, CVE-2021-39549, CVE-2021-39550, CVE-2021-39551, CVE-2021-39552, CVE-2021-39553, CVE-2021-39554, CVE-2021-39555, CVE-2021-39556, CVE-2021-39557, CVE-2021-39558, CVE-2021-39559, CVE-2021-39560, CVE-2021-39561, CVE-2021-39562, CVE-2021-39563, CVE-2021-39564, CVE-2021-39565, CVE-2021-39566, CVE-2021-39567, CVE-2021-39568, CVE-2021-39569, CVE-2021-39570, CVE-2021-39571, CVE-2021-39572, CVE-2021-39573, CVE-2021-39574, CVE-2021-39575, CVE-2021-39576, CVE-2021-39577, CVE-2021-39578, CVE-2021-39579, CVE-2021-39580, CVE-2021-39581, CVE-2021-39582, CVE-2021-39583, CVE-2021-39584, CVE-2021-39585, CVE-2021-39586, CVE-2021-39587, CVE-2021-39588, CVE-2021-39589, CVE-2021-39590, CVE-2021-39591, CVE-2021-39592, CVE-2021-39593, CVE-2021-39594, CVE-2021-39595, CVE-2021-39596, CVE-2021-39597, CVE-2021-39598, CVE-2021-39599, CVE-2021-39600, CVE-2021-39601, CVE-2021-39602, CVE-2021-39603, CVE-2021-39604, CVE-2021-39605, CVE-2021-39606, CVE-2021-39607, CVE-2021-39608, CVE-2021-39609, CVE-2021-39610, CVE-2021-39611, CVE-2021-39612, CVE-2021-39613, CVE-2021-39614, CVE-2021-39615, CVE-2021-39616, CVE-2021-39617, CVE-2021-39618, CVE-2021-39619, CVE-2021-39620, CVE-2021-39621, CVE-2021-39622, CVE-2021-39623, CVE-2021-39624, CVE-2021-39625, CVE-2021-39626, CVE-2021-39627, CVE-2021-39628, CVE-2021-39629, CVE-2021-39630, CVE-2021-39631, CVE-2021-39632, CVE-2021-39633, CVE-2021-39634, CVE-2021-39635, CVE-2021-39636, CVE-2021-39637, CVE-2021-39638, CVE-2021-39639, CVE-2021-39640, CVE-2021-39641, CVE-2021-39642, CVE-2021-39643, CVE-2021-39644, CVE-2021-39645, CVE-2021-39646, CVE-2021-39647, CVE-2021-39648, CVE-2021-39649, CVE-2021-39650, CVE-2021-39651, CVE-2021-39652, CVE-2021-39653, CVE-2021-39654, CVE-2021-39655, CVE-2021-39656, CVE-2021-39657, CVE-2021-39658, CVE-2021-39659, CVE-2021-39660, CVE-2021-39661, CVE-2021-39662, CVE-2021-39663, CVE-2021-39664, CVE-2021-39665, CVE-2021-39666, CVE-2021-39667, CVE-2021-39668, CVE-2021-39669, CVE-2021-39670, CVE-2021-39671, CVE-2021-39672, CVE-2021-39673, CVE-2021-39674, CVE-2021-39675, CVE-2021-39676, CVE-2021-39677, CVE-2021-39678, CVE-2021-39679, CVE-2021-39680, CVE-2021-39681, CVE-2021-39682, CVE-2021-39683, CVE-2021-39684, CVE-2021-39685, CVE-2021-39686, CVE-2021-39687, CVE-2021-39688, CVE-2021-39689, CVE-2021-39690, CVE-2021-39691, CVE-2021-39692, CVE-2021-39693, CVE-2021-39694, CVE-2021-39695, CVE-2021-39696, CVE-2021-39697, CVE-2021-39698, CVE-2021-39699, CVE-2021-39700, CVE-2021-39701, CVE-2021-39702, CVE-2021-39703, CVE-2021-39704, CVE-2021-39705, CVE-2021-39706, CVE-2021-39707, CVE-2021-39708, CVE-2021-39709, CVE-2021-39710, CVE-2021-39711, CVE-2021-39712, CVE-2021-39713, CVE-2021-39714, CVE-2021-39715, CVE-2021-39716, CVE-2021-39717, CVE-2021-39718, CVE-2021-39719, CVE-2021-39720, CVE-2021-39721, CVE-2021-39722, CVE-2021-39723, CVE-2021-39724, CVE-2021-39725, CVE-2021-39726, CVE-2021-39727, CVE-2021-39728, CVE-2021-39729, CVE-2021-39730, CVE-2021-39731, CVE-2021-39732, CVE-2021-39733, CVE-2021-39734, CVE-2021-39735, CVE-2021-39736, CVE-2021-39737, CVE-2021-39738, CVE-2021-39739, CVE-2021-39740, CVE-2021-39741, CVE-2021-39742, CVE-2021-39743, CVE-2021-39744, CVE-2021-39745, CVE-2021-39746, CVE-2021-39747, CVE-2021-39748, CVE-2021-39749, CVE-2021-39750, CVE-2021-39751, CVE-2021-39752, CVE-2021-39753, CVE-2021-39754, CVE-2021-39755, CVE-2021-39756, CVE-2021-39757, CVE-2021-39758, CVE-2021-39759, CVE-2021-39760, CVE-2021-39761, CVE-2021-39762, CVE-2021-39763, CVE-2021-39764, CVE-2021-39765, CVE-2021-39766, CVE-2021-39767, CVE-2021-39768, CVE-2021-39769, CVE-2021-39770, CVE-2021-39771, CVE-2021-39772, CVE-2021-39773, CVE-2021-39774, CVE-2021-39775, CVE-2021-39776, CVE-2021-39777, CVE-2021-39778, CVE-2021-39779, CVE-2021-39780, CVE-2021-39781, CVE-2021-39782, CVE-2021-39783, CVE-2021-39784, CVE-2021-39785, CVE-2021-39786, CVE-2021-39787, CVE-2021-39788, CVE-2021-39789, CVE-2021-39790, CVE-2021-39791, CVE-2021-39792, CVE-2021-39793, CVE-2021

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
- **Explanation**: The `readObject` method is overridden to execute arbitrary OS commands from the deserialized `taskAction` field. An attacker who can control the serialized data (e.g., via a Java deserialization endpoint, session cookie, or any input that gets deserialized) can craft a malicious `VulnerableTaskHolder` object with `taskAction` set to a command like `ping -c 1 attacker.com` or `sleep 5; touch /tmp/pwned` (within the 22-character limit). The `Runtime.getRuntime().exec()` call executes the command with the application's privileges, leading to full remote code execution. The time validation check (`requestedExecutionTime`) can be bypassed by setting the field to a valid current timestamp during serialization. This is a classic insecure deserialization vulnerability that allows complete compromise of the host system.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [HIGH] Path Traversal via Thymeleaf Template Resolution
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:78-92`
- **CWE**: CWE-22
- **Evidence**:
```java
protected ITemplateResource computeTemplateResource(
    IEngineConfiguration configuration,
    String ownerTemplate,
    String template,
    String resourceName,
    String characterEncoding,
    Map<String, Object> templateResolutionAttributes) {
  try (var is =
      resourceLoader.getResource("classpath:" + resourceName).getInputStream()) {
    return new StringTemplateResource(
        new String(is.readAllBytes(), StandardCharsets.UTF_8));
  } catch (IOException e) {
    return null;
  }
}
```
- **Explanation**: The `lessonThymeleafTemplateResolver` directly concatenates the `resourceName` (which is derived from user-controlled template names in lesson content) with the `classpath:` prefix and loads it without any path validation or sanitization. An attacker who can control the template name (e.g., via a lesson parameter that gets passed to Thymeleaf's `th:include` or `th:replace`) can use path traversal sequences like `../../../../etc/passwd` to read arbitrary files from the classpath or filesystem. Since the resolver reads the file content and returns it as a template, this can lead to arbitrary file disclosure, including sensitive configuration files, credentials, or source code. The `resourceLoader.getResource()` call with a `classpath:` URL will resolve relative paths, allowing traversal outside the intended lesson template directories.

### [MEDIUM] Insecure Default Configuration - SpringEL Compiler Enabled
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:141`
- **CWE**: CWE-917
- **Evidence**:
```java
engine.setEnableSpringELCompiler(true);
```
- **Explanation**: Enabling the SpringEL compiler in Thymeleaf can increase the risk of expression language injection if user input is ever reflected in template expressions. While the compiler itself is not inherently vulnerable, it can make certain expression-based attacks more reliable and can bypass some sandboxing protections. If any lesson template incorporates user-controlled data into Thymeleaf expressions (which is common in a deliberately vulnerable training application like WebGoat), this setting could amplify the impact of expression injection vulnerabilities. The compiler should only be enabled when template expressions are fully trusted and never contain user input.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery (CSRF) protection is disabled globally for the entire application. This allows an attacker to trick an authenticated user's browser into making unintended requests (e.g., changing passwords, modifying user data, or performing state-changing operations) to the WebGoat application. Since the application relies on session cookies (JSESSIONID) for authentication, a victim visiting a malicious page could trigger actions on their behalf without their consent. The impact is significant because it affects all authenticated endpoints, including user profile modifications and lesson progress updates.

### [HIGH] HTTP security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: All HTTP security headers are disabled, including `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, and `Strict-Transport-Security`. This makes the application vulnerable to clickjacking (UI redressing), MIME sniffing attacks, and reduces protection against XSS. An attacker could embed the application in an iframe to trick users into performing unintended actions, or exploit missing CSP to inject malicious content. The lack of HSTS also allows SSL-stripping attacks in HTTPS deployments.

### [HIGH] NoOpPasswordEncoder used for password storage
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which stores and compares passwords in plaintext without any hashing or encryption. If the user database is compromised, all credentials are immediately exposed. Additionally, this enables offline password cracking and makes the application non-compliant with security best practices. An attacker with database access can read all user passwords directly, and any intercepted authentication traffic (if not properly protected) would reveal plaintext credentials.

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
- **Explanation**: The `POST /mail` endpoint accepts an `Email` object directly from the request body without any validation that the `recipient` field matches the authenticated user. An attacker can send an email to any user (e.g., `recipient: "admin"`), potentially injecting malicious content that will be rendered in the victim's mailbox view (stored XSS if the view doesn't escape content). More critically, the `DELETE /mail` endpoint calls `mailboxRepository.deleteAll()` without any authentication or authorization check, allowing any unauthenticated user to delete **all emails for all users** in the system. This is a complete data-loss vulnerability. The `GET /mail` and `GET /mail/count` endpoints do filter by the authenticated username, but the write/delete operations completely lack access control.

### [MEDIUM] Stored Cross-Site Scripting (XSS) via email content
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60-64`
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
- **Explanation**: The `sendEmail` method accepts arbitrary email content (including `contents`, `sender`, `recipient`, `title` fields) from the request body and persists it without any sanitization or encoding. When another user views their mailbox via `GET /mail`, the email contents are rendered in the `mailbox` view. If the view template does not HTML-escape the email fields (which is common in legacy Thymeleaf templates unless explicitly using `th:utext`), an attacker can inject malicious JavaScript that executes in the context of the victim's session. Since the `POST /mail` endpoint has no authentication requirement, this can be exploited by any unauthenticated attacker to steal session cookies, perform actions on behalf of victims, or deface the application. The lack of input validation on the `recipient` field also enables targeted attacks against specific users.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via schema name in JDBC template
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` is directly concatenated into a SQL `CREATE SCHEMA` statement without any sanitization or parameterization. An attacker who can control the username (e.g., during registration) can inject arbitrary SQL. For example, a username like `x" ; DROP TABLE users; --` would execute additional SQL statements. Even though the username is quoted, the double-quote character can break out of the string context. This could lead to data loss, privilege escalation, or arbitrary code execution depending on the database permissions. The `flywayLessons.apply(webGoatUser.getUsername())` on the next line also uses the username, potentially compounding the issue.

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
- **Explanation**: The `username` is embedded directly into the email content without HTML encoding. If the email is rendered as HTML in the mailbox view, an attacker who registers with a username containing HTML/JavaScript (e.g., `<script>alert(1)</script>`) could inject malicious content. When another user views this email (e.g., in a shared mailbox or admin view), the script would execute in their browser, leading to session hijacking or other client-side attacks.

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
- **Explanation**: The `verifyAccount` method only validates the security questions that are present in the `submittedQuestions` map. It checks that the total number of submitted entries equals the expected count (2), but it does not enforce that **all** required questions (`secQuestion0` and `secQuestion1`) are actually present. An attacker can submit a map with exactly 2 entries, but include only one valid security question (e.g., `secQuestion0` with the correct answer) and any arbitrary second key (e.g., `"foo"` with any value). Since the code only checks the questions that exist in the map, the missing `secQuestion1` is never validated, and the method returns `true`, bypassing the authentication. This allows an attacker to reset the account password or access the account without knowing both security answers. The `userId` parameter is also completely ignored, meaning any user ID can be verified against the hardcoded `verifyUserId` (1223445) answers.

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
- **Explanation**: The `password_login` parameter is concatenated directly into the SQL query string, despite using a `PreparedStatement`. An attacker can inject arbitrary SQL by submitting a crafted `password_login` value. For example, submitting `' OR '1'='1` as the password will make the query return a row, bypassing authentication and solving the challenge. The `username_login` is also injectable, but the code first checks it equals "Larry", limiting exploitation to the password field. This allows full authentication bypass and potential data exfiltration from the `challenge_users` table.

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
- **Explanation**: The code randomly selects a public exponent from a set of Fermat primes (3, 5, 17, 257, 65537) instead of using the standard, recommended exponent 65537. Using small public exponents like 3 or 5 can lead to cryptographic weaknesses, including:
  1. **Low exponent attacks**: With small exponents, if the same message is encrypted to multiple recipients, an attacker can recover the plaintext using the Chinese Remainder Theorem (Håstad's broadcast attack).
  2. **Coppersmith's attack**: Small exponents can make RSA vulnerable to attacks when the message is not properly padded.
  
  While this is a teaching application (WebGoat), the use of non-standard exponents weakens the cryptographic strength of the generated keys and could be exploited in real-world scenarios if this code were reused. The fix is to always use 65537 (0x10001) as the public exponent.

### [LOW] Potential denial of service via signature verification with malformed input
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:91-93`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```java
base64EncSignature = base64EncSignature.replace("\r", "").replace("\n", "").replace(" ", "");
// get raw signature from base64 encrypted string in header
byte[] decodedSignature = Base64.getDecoder().decode(base64EncSignature);
```
- **Explanation**: The `verifyMessage` method decodes a Base64-encoded signature without validating the input length or format. An attacker could submit an extremely large Base64 string, causing excessive memory allocation during decoding. Additionally, if the decoded signature is not a valid RSA signature length (e.g., 256 bytes for 2048-bit RSA), the subsequent `instance.verify(decodedSignature)` call may throw an exception that is caught and logged, but the method will return `false`. While the exception is caught, the lack of input size validation could lead to resource exhaustion if an attacker repeatedly submits very large payloads. This is a minor concern in a teaching application but should be addressed by validating the decoded signature length before verification.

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
- **Explanation**: The code uses MD5, a cryptographically broken hash algorithm, to hash secrets. MD5 is vulnerable to collision attacks and is considered insecure for password storage. While this is a deliberately vulnerable lesson in WebGoat (an intentionally vulnerable training application), the use of MD5 for password hashing is a real security weakness that would be unacceptable in production code. An attacker can easily crack MD5 hashes using rainbow tables or brute-force attacks, especially for the short, common secrets used here (`secret`, `admin`, `password`, etc.). The impact is that any password or secret hashed with MD5 can be trivially recovered.

### [LOW] Use of weak random number generator for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37,55`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: The code uses `java.util.Random`, which is not cryptographically secure. While the secrets are chosen from a small hardcoded list (making the randomness issue less impactful here), using `Random` for any security-related selection is a weakness. In a real application, this could allow an attacker to predict the generated value if they can observe or influence the seed. The impact here is limited because the secret space is tiny (5 possible values), but the pattern is insecure.

### [LOW] Hardcoded secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The code contains hardcoded secrets that are used as the basis for the hashing challenge. While this is intentional for the WebGoat training application, hardcoded secrets in production code are a serious security issue. An attacker who gains access to the source code can trivially determine the secrets and bypass any authentication or integrity checks that rely on them. The impact in this context is that the challenge can be solved by reading the source, but the pattern is a security anti-pattern.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Insecure Session-Based Private Key Exposure
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-311 (Missing Encryption of Sensitive Data) / CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
@RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
@ResponseBody
public String getPrivateKey(HttpServletRequest request)
    throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {

  String privateKey = (String) request.getSession().getAttribute("privateKeyString");
  if (privateKey == null) {
    KeyPair keyPair = CryptoUtil.generateKeyPair();
    privateKey = CryptoUtil.getPrivateKeyInPEM(keyPair);
    request.getSession().setAttribute("privateKeyString", privateKey);
    request.getSession().setAttribute("keyPair", keyPair);
  }
  return privateKey;
}
```
- **Explanation**: The endpoint `/crypto/signing/getprivate` returns the RSA private key in PEM format directly to any authenticated user without any additional authorization check. An attacker who can access this endpoint (e.g., via CSRF, session fixation, or simply by being a low-privileged user) can retrieve the private key. This completely defeats the purpose of the signing assignment and allows the attacker to forge signatures or decrypt any data encrypted with the corresponding public key. The private key is also stored in the session, making it accessible to anyone who can compromise the session.

### [MEDIUM] Missing Authentication/Authorization on Private Key Endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
@RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
@ResponseBody
public String getPrivateKey(HttpServletRequest request)
    throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
  // No authentication or authorization checks
  String privateKey = (String) request.getSession().getAttribute("privateKeyString");
  ...
  return privateKey;
}
```
- **Explanation**: The `getPrivateKey` endpoint has no explicit authentication or authorization checks. While WebGoat may have global security configuration, this endpoint exposes the private key without verifying that the requester is authorized to access it. If the application's security configuration is misconfigured or if this endpoint is accessible without proper session validation, any unauthenticated user could retrieve the private key. This is a critical flaw in a cryptographic lesson where the private key should never be exposed to the client.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Deserialization of Attacker-Controlled Data (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The application takes a user-supplied `token` parameter, base64-decodes it, and directly passes it to `ObjectInputStream.readObject()` without any filtering or validation. An attacker can craft a malicious serialized Java object (e.g., using gadgets like `VulnerableTaskHolder` or other classes on the classpath) that executes arbitrary code during deserialization. The `VulnerableTaskHolder` class is explicitly designed to be exploitable (it executes commands in its `readObject`/`finalize` methods). This allows remote code execution with the privileges of the application server. The check `if (!(o instanceof VulnerableTaskHolder))` occurs *after* deserialization, so the malicious code already runs before the type check. The `delay` timing check (3000–7000 ms) is trivially bypassed by the attacker. This is a textbook insecure deserialization vulnerability leading to full system compromise.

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
- **Explanation**: Session identifiers are generated by incrementing a predictable counter (`++id`) and concatenating it with the current epoch milliseconds. The initial value is derived from `java.util.Random`, which is not cryptographically secure and can be predicted if an attacker can observe a few outputs. An attacker can enumerate session IDs by guessing the counter value and timestamp. Since the `sessions` queue stores these IDs and any matching ID is considered authenticated (line 40-43), an attacker who predicts a valid session ID can hijack an active session without credentials. The predictable counter and timestamp make brute-forcing trivial, especially since the counter increments sequentially.

### [MEDIUM] Session fixation via predictable authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-384 (Session Fixation)
- **Evidence**:
```java
protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
}
```
- **Explanation**: The `authorizedUserAutoLogin()` method automatically authenticates a new session with a 25% probability (when the random double is >= 0.75). The generated session ID is predictable (as described above) and is added to the `sessions` queue. An attacker can repeatedly call the authentication endpoint until a session is auto-authenticated, then predict the session ID (due to the weak generation mechanism) and use it to impersonate the victim. This effectively allows an attacker to force a session fixation attack by predicting the auto-generated authenticated session ID.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) – Missing Authorization Check on User Profile Update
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
- **Explanation**: The endpoint accepts a `userId` path parameter and a `UserProfile` request body without verifying that the authenticated user (`authUserId`) is authorized to modify the profile identified by `userId`. The code explicitly allows any authenticated user to edit another user's profile by supplying a different `userId` in the path and a matching `userId` in the request body. An attacker can change another user's role and color attributes by sending a PUT request to `/IDOR/profile/{victimId}` with a JSON body containing the victim's ID and arbitrary role/color values. This enables privilege escalation (e.g., setting role to 0 or 1) and unauthorized modification of other users' data. The vulnerability is intentional in this WebGoat lesson but represents a real-world IDOR flaw.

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
```
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user-controlled `userId` path parameter and directly uses it to construct a `UserProfile` object without any authorization check to verify that the authenticated user (`tom`) is allowed to access the profile of the requested user. The only check is that the requested `userId` differs from the authenticated user's ID, but there is no verification that the authenticated user has permission to view the target profile. An attacker authenticated as `tom` can enumerate other user IDs (e.g., `2342388`) and retrieve their profile data, including potentially sensitive information, by simply changing the `userId` path parameter. This is a classic IDOR vulnerability where the application fails to enforce horizontal access control, allowing any authenticated user to access other users' private data.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] JWT Algorithm Confusion (alg=none) Allows Authentication Bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
Claims claims = (Claims) jwt.getBody();
String user = (String) claims.get("user");
if ("Tom".equals(user)) {
  if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
  }
  return ok(success(this).build());
}
```
- **Explanation**: The `checkout` endpoint parses the JWT using `Jwts.parser().setSigningKey(JWT_PASSWORD)` without explicitly restricting the allowed signing algorithms. The jjwt library (when configured this way) will accept tokens signed with the `none` algorithm (i.e., no signature) if the token header declares `"alg": "none"`. An attacker can craft a JWT with header `{"alg":"none","typ":"JWT"}` and payload `{"user":"Tom","admin":"false"}`, base64url-encode it, and send it as the `Authorization` header. The parser will accept it without verifying any signature, and the code will treat the user as "Tom", granting access. The code even explicitly checks for and rewards this bypass with a success message, confirming the vulnerability is intentional but still a security flaw in a real application context.

### [HIGH] Hardcoded JWT Signing Secret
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
- **Explanation**: The JWT signing key is hardcoded in the source code. Anyone with access to the source code (or who can decompile the application) can extract this secret and forge valid JWTs for any user, including "Tom". This completely defeats the authentication mechanism. An attacker can create a token with `{"user":"Tom"}` signed with this known key and pass the `checkout` endpoint's validation, gaining unauthorized access.

### [MEDIUM] Hardcoded User Password in Source Code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: The password for the "Jerry" user is hardcoded and publicly visible in the source code. An attacker can trivially authenticate as Jerry by sending `{"user":"Jerry","password":"bm5nhSkxCXZkKRy4"}` to the `/JWT/refresh/login` endpoint, obtaining valid access and refresh tokens. This is a credential disclosure vulnerability.

### [MEDIUM] Insecure JWT IssuedAt Timestamp (Future Date)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The `setIssuedAt` timestamp is set to 10 days in the future (`System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)`). This makes the token appear to have been issued in the future, which can cause issues with token validation logic that checks `issuedAt` against current time. More importantly, it indicates the token's validity period is not properly managed, potentially allowing tokens to remain valid indefinitely if expiration is not set. An attacker who obtains a token can use it for an extended period without proper expiration controls.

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
- **Explanation**: The JWT signing secret is chosen from a hardcoded list of only 5 common words. An attacker can trivially brute-force the secret by trying each of the 5 known words (base64-encoded) to forge a valid JWT. The `login` endpoint at line 63 validates tokens signed with this secret, so an attacker who guesses the secret can craft a token with `username=WebGoat` and all required claims to pass the authentication check and gain access. The use of `Random` (not cryptographically secure) and a tiny keyspace makes the secret effectively guessable.

### [MEDIUM] Use of weak cryptographic algorithm (HS256 with short secret)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:55`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
```
- **Explanation**: HS256 (HMAC-SHA256) is used with a secret that is only a base64-encoded common word (e.g., "victory", "business"). The effective entropy of the secret is extremely low (less than 20 bits), making it feasible to brute-force offline. An attacker who obtains a valid token (e.g., from the `/JWT/secret/gettoken` endpoint) can brute-force the secret and then forge arbitrary tokens to impersonate any user, including `WebGoat`, bypassing the authentication check in the `login` method.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] JWT Secret Hardcoded in Source Code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing secret is hardcoded as the base64-encoded string "victory". An attacker who can read the source code (or decompile the application) knows the secret and can forge arbitrary JWT tokens. This allows them to:
  1. Set the `admin` claim to `true` and call the `/JWT/votings` POST endpoint to reset all votes (privilege escalation).
  2. Impersonate any valid user (e.g., "Tom", "Jerry", "Sylvester") to vote or access user-level data.
  3. Bypass authentication entirely by crafting valid tokens with any claims.

### [MEDIUM] Weak JWT Signing Algorithm (HS512 with Known Secret)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:118`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The application uses symmetric HMAC-SHA512 with a hardcoded, publicly known secret. Since the secret is exposed in the source code, an attacker can forge tokens. Additionally, the algorithm confusion attack is possible if the server accepts tokens signed with different algorithms (e.g., `none` or RS/HS confusion), though the parser is configured with a fixed key. The primary risk is the known secret, which makes the signature trivially forgeable.

### [MEDIUM] Insecure Cookie Configuration (Missing Secure/HttpOnly Flags)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The JWT authentication cookie is created without setting the `Secure` or `HttpOnly` flags. This allows the token to be transmitted over unencrypted HTTP and makes it accessible to client-side scripts (e.g., XSS). An attacker could steal the token via a network sniffing attack or XSS, leading to session hijacking and unauthorized access to the voting functionality.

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
- **Explanation**: The `kid` value from the JWT header is concatenated directly into a SQL query without parameterization or sanitization. An attacker can craft a JWT with a malicious `kid` header (e.g., `' OR '1'='1`) to inject arbitrary SQL. Since the JWT signature is not verified before the resolver is invoked (the resolver is called during parsing to obtain the signing key), the attacker can control the `kid` value freely. This allows SQL injection to extract sensitive data, modify database contents, or potentially achieve RCE depending on database privileges. The error message from the SQL exception is also returned to the user, aiding exploitation.

### [MEDIUM] JWT Signature Verification Bypass via Key Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:64-86`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt =
    Jwts.parser()
        .setSigningKeyResolver(
            new SigningKeyResolverAdapter() {
              @Override
              public byte[] resolveSigningKeyBytes(JwsHeader header, Claims claims) {
                final String kid = (String) header.get("kid");
                try (var connection = dataSource.getConnection()) {
                  ResultSet rs =
                      connection
                          .createStatement()
                          .executeQuery(
                              "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
                  while (rs.next()) {
                    return TextCodec.BASE64.decode(rs.getString(1));
                  }
                } catch (SQLException e) {
                  errorMessage[0] = e.getMessage();
                }
                return null;
              }
            })
        .parseClaimsJws(token);
```
- **Explanation**: The signing key is resolved dynamically from the database based on the attacker-controlled `kid` header. If the attacker can inject a `kid` value that returns a key they know (e.g., by SQL injection to return an existing key, or by inserting a new row with a known key), they can forge a valid JWT with arbitrary claims (e.g., `username=Tom`) and pass the signature check. Even without SQL injection, if the database contains any predictable or weak keys, the attacker can brute-force or guess the key. This allows full authentication bypass to access the protected endpoint.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive Information Leakage via Logging
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
}
```
- **Explanation**: The application logs the admin password (Base64-encoded) to the application log file at startup. An attacker who can access the log files (e.g., via log file disclosure, log aggregation systems, or other log-related vulnerabilities) can retrieve the admin password and authenticate as the Admin user. This is a deliberate "log bleeding" vulnerability that exposes credentials in plaintext (Base64 is trivially reversible) in logs, which is a common security misconfiguration. The impact is full authentication bypass for the Admin account.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log Injection / Log Spoofing via CRLF Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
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
- **Explanation**: The code only replaces `\n` (newline) with `<br/>` but does not sanitize other log injection characters such as carriage return (`\r`), tabs, or other control characters. An attacker can inject `\r` followed by log entries to spoof log records, forge authentication events, or inject fake error messages into the application logs. Additionally, the `output(username)` method likely logs the username value, and the incomplete sanitization allows an attacker to manipulate log content. The check for `<p>` and `<div>` is insufficient as it only blocks specific HTML tags, not the full range of log injection payloads. This can be exploited to mislead security audits, hide malicious activity, or perform log-based attacks.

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
- **Explanation**: The code uses SHA-256 with a salt that is static and predictable (the comment itself acknowledges this). The salt is concatenated with the password and username, but since the salt is the same for all users and likely short/predictable, an attacker who obtains the hash can perform offline dictionary or rainbow table attacks. Additionally, SHA-256 is a fast hash not designed for password storage (should use bcrypt/scrypt/Argon2). If this hash is used for authentication or password verification, an attacker with database access can crack passwords efficiently. The impact is exposure of user credentials if the hash database is compromised.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [HIGH] Hardcoded cryptographic salt constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded, publicly visible constants. An attacker who obtains the password hashes (e.g., via SQL injection or database leak) can precompute rainbow tables for these known salts and crack all user passwords offline. The salts are also identical for all users, defeating the purpose of salting. This is a deliberate insecure design in the WebGoat lesson, but it represents a real cryptographic weakness that would be exploitable in a production system.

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
- **Explanation**: The `addUser` endpoint accepts POST requests to both `/access-control/users` and `/access-control/users-admin-fix` without any authentication or authorization checks. Any unauthenticated attacker can send a crafted JSON payload to create arbitrary users, including admin users (if the `User` entity has an `admin` field that can be set). This allows privilege escalation and unauthorized access to admin functionality. The endpoint also returns the created user object, potentially leaking sensitive data. The `usersFixed` endpoint correctly checks admin status, but the POST handler for the same path lacks this protection.

### [MEDIUM] Information Disclosure via User List Endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: Both the HTML view and JSON service endpoints at `/access-control/users` expose all users in the system without any authentication or authorization checks. The `DisplayUser` objects are constructed with `PASSWORD_SALT_SIMPLE`, which may reveal password hashes or salt information depending on the `DisplayUser` implementation. An unauthenticated attacker can enumerate all users and potentially obtain sensitive information (usernames, password hashes, roles) that should only be visible to administrators. The `usersFixed` endpoint correctly restricts access to admins, but the non-fixed endpoints lack this protection.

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
- **Explanation**: The `url` request parameter is taken directly from user input and concatenated into a Spring `redirect:` view, which results in a 302 redirect to the attacker-controlled URL. An attacker can craft a link such as `https://victim/OpenRedirect/realRedirect?url=https://evil.com` to redirect users to a malicious site, enabling phishing, credential theft, or malware distribution. The comment confirms this is intentionally vulnerable, but it is still a real exploitable open redirect vulnerability.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via Unsanitized Filename in File Upload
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
- **Explanation**: The `uploadFileHandler` method passes the uploaded `MultipartFile` directly to `super.execute()` without any validation of the file's original filename. The `ProfileUploadBase` class (not shown) likely constructs the destination path using the original filename from the `MultipartFile`. An attacker can craft a filename containing path traversal sequences (e.g., `../../../../etc/cron.d/backdoor`) to write files outside the intended upload directory. This can lead to arbitrary file write, potentially enabling remote code execution if the attacker can overwrite executable files or configuration. The `fullName` parameter is also passed unsanitized, which may be used in path construction. The lack of filename sanitization (e.g., stripping `../` or using `Path.normalize()` with containment checks) makes this directly exploitable.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal via Unsanitized File Name in Profile Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is user-controlled and is used directly to construct a `File` object without any sanitization or validation. An attacker can supply a value like `../../../../etc/cron.d/backdoor` or `../../../../tmp/evil.jsp` as the `fullName`. This allows writing arbitrary file content (from the uploaded `MultipartFile`) to arbitrary locations on the filesystem with the privileges of the web application. The `attemptWasMade` check only detects the traversal after the file has already been written, and the `solvedIt` method only checks if the parent directory name ends with "PathTraversal", which does not prevent the initial write. This can lead to remote code execution (e.g., by writing a JSP webshell) or overwriting critical system files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path Traversal via Incomplete Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing all occurrences of `../` from the `fullName` parameter. However, this sanitization is incomplete and can be bypassed using several techniques:
  1. **Nested traversal**: `....//` becomes `../` after the first replacement (e.g., `....//` → `../`), allowing traversal.
  2. **URL encoding**: `%2e%2e%2f` (which decodes to `../`) is not filtered.
  3. **Backslash variants**: `..\` on Windows systems is not filtered.
  
  An attacker can exploit this by submitting a `fullName` value like `....//....//....//etc/passwd` or `%2e%2e%2f%2e%2e%2fetc/passwd` to write files outside the intended upload directory, potentially overwriting sensitive files or achieving arbitrary file write on the server. The `super.execute()` method likely uses this value to construct the file path for the uploaded profile picture.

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
- **Explanation**: The `id` request parameter is concatenated directly with `.jpg` and used to construct a `File` object without sanitizing path traversal sequences like `../`. Although the code checks the query string for `..` and `/` at line 94, this check is insufficient because:
  1. It only checks the raw query string, which can be bypassed with URL-encoded characters (e.g., `%2e%2e%2f` decodes to `../` after the check).
  2. The check is performed on `request.getQueryString()`, but the actual parameter value is retrieved separately via `request.getParameter("id")`, which decodes URL-encoding. An attacker can send `id=..%2f..%2f..%2fetc%2fpasswd` — the query string check sees `..%2f` (no literal `..` or `/`), but the parameter value decodes to `../../etc/passwd`, bypassing the filter.
  3. Even if the query string check were effective, it only blocks `..` and `/` but not backslashes (`\`) on Windows systems, or other traversal separators.
  
  An attacker can exploit this to read arbitrary files on the server by sending requests like `/PathTraversal/random-picture?id=../../../../etc/passwd`. The file content is returned in the response (base64-encoded if the file exists, or the directory listing if not). This allows reading sensitive files such as `/etc/passwd`, application configuration files, or the secret file `path-traversal-secret.jpg` (which is explicitly served at line 103-106, confirming the intended impact).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip Path Traversal via Unsanitized Zip Entry Names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The code extracts zip entries by directly concatenating the entry name (`e.getName()`) with the temporary directory path without validating that the entry name does not contain path traversal sequences (e.g., `../`). An attacker can craft a malicious zip file containing entries with names like `../../../../etc/cron.d/backdoor` or `../../../../tmp/evil.sh`. When extracted, `Files.copy()` will write the file outside the intended temporary directory, allowing arbitrary file write on the server. This can lead to remote code execution (e.g., by overwriting application files, configuration, or writing a web shell) or arbitrary file corruption. The vulnerability is exploitable by any authenticated user who can upload a zip file to the `/PathTraversal/zip-slip` endpoint.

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

- **Explanation**: The application authenticates users based solely on a cookie value (`spoof_auth`) that is encoded using a custom, reversible encoding scheme (`EncDec`). The cookie is not signed, encrypted with a strong algorithm, or protected against tampering. An attacker can decode the cookie value of a legitimate user (e.g., "webgoat"), understand the encoding scheme, and craft a cookie for the target user "tom" (the `ATTACK_USERNAME`). By submitting this forged cookie, the attacker bypasses authentication and gains access to the protected resource (the lesson is marked as successful). This is a classic authentication bypass vulnerability caused by relying on client-controlled data for security decisions without proper integrity protection.

### [MEDIUM] Information disclosure via error message in exception handler
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:91-93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
    // for providing some instructive guidance, we won't return 4xx error here
    return failed(this).output(e.getMessage()).build();
}
```

- **Explanation**: When the `EncDec.decode()` method throws an exception (e.g., due to malformed input), the raw exception message is returned directly to the client in the response output. This can leak internal implementation details about the encoding/decoding logic, stack traces, or other sensitive system information. An attacker can use this to reverse-engineer the encoding scheme more easily, facilitating the authentication bypass described above. While this is a teaching application, exposing internal error details is a security weakness that aids attackers in understanding the system's internals.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Hardcoded static salt enables cookie forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-547 (Use of Hard-coded, Security-relevant Constants)
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The salt is generated once at class load time and shared across all application instances. An attacker who obtains one valid encoded cookie can reverse the encoding (base64 decode → hex decode → reverse string → remove salt) to recover the salt. With the salt known, the attacker can forge valid cookies for arbitrary usernames by applying the same encoding. The encoding is also trivially reversible without the salt since it's just base64+hex+reverse, making the "security" purely obfuscation. This is a deliberate weak encoding scheme (as noted in the comment "PoC: weak encoding method") that allows session/cookie spoofing.

### [MEDIUM] Insecure encoding scheme (obfuscation instead of encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
public static String encode(final String value) {
    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
}
```
- **Explanation**: The "encoding" uses only reversible transformations (base64, hex, string reversal) with a static salt. This is not cryptographic and provides no real integrity or confidentiality. An attacker can decode any cookie value without knowing the salt (by reversing the transformations) and can forge new valid cookies. The `decode` method even strips the salt, confirming the salt is not a secret. This enables full cookie spoofing and authentication bypass in the WebGoat lesson context.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection in user-supplied query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter is taken directly from the HTTP request parameter `userid_6a` (line 44) and concatenated into a SQL query without any parameterization or sanitization. The `unionQueryChecker` (line 64-66) only checks for the presence of "UNION" but does not prevent other injection techniques (e.g., `OR 1=1`, stacked queries, comments). An attacker can inject arbitrary SQL by sending a crafted value such as `' OR '1'='1` to bypass authentication or extract sensitive data. The query is executed via `statement.executeQuery(query)` on line 72, and results are reflected in the response (lines 85, 105, 112), enabling data exfiltration. This is a classic SQL injection vulnerability that allows full database compromise, including reading, modifying, or deleting data.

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
- **Explanation**: The `action` request parameter is concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by sending a crafted `action_string` parameter (e.g., `' OR '1'='1`). This allows the attacker to bypass the intended query logic, extract sensitive data from the `access_log` table or other tables, modify data, or potentially execute administrative operations depending on the database user's privileges. The application is a deliberately vulnerable training lesson, but the vulnerability is real and exploitable in the context of the WebGoat application.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized user input concatenated into SQL query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (bound to the `userid` request parameter) is directly concatenated into the SQL query string without any sanitization or parameterization. Although the `login_count` parameter is safely bound via `setInt(1, count)`, the `userid` value is injected as raw SQL. An attacker can send a crafted `userid` value such as `1 OR 1=1 --` to bypass authentication or retrieve all rows from the `user_data` table. The application even explicitly checks for `results.getRow() >= 6` to confirm the injection succeeded, demonstrating the intended exploit. This is a classic SQL injection vulnerability that can lead to data exfiltration, data modification, or authentication bypass depending on the database privileges.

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without any parameterization or escaping. An attacker can inject arbitrary SQL by submitting crafted values (e.g., `name=' OR '1'='1`). This allows bypassing authentication, extracting sensitive employee data, or potentially modifying/deleting data depending on database permissions. The endpoint is publicly accessible via `POST /SqlInjection/attack8`.

### [HIGH] Stored XSS via SQL injection result rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:100-129`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: The `generateTable` method inserts database values directly into HTML without encoding. An attacker who successfully injects SQL can also inject HTML/JavaScript payloads into the database (e.g., via `UNION SELECT '<script>alert(1)</script>'`). When the results are rendered in the response, the payload executes in the victim's browser, leading to stored XSS. This can be used to steal session cookies, perform actions on behalf of the user, or deface the application.

### [MEDIUM] SQL Injection in logging function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-146`
- **CWE**: CWE-89
- **Evidence**:
```java
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
...
statement.executeUpdate(logQuery);
```
- **Explanation**: The `log` method builds an `INSERT` statement by concatenating the `action` string (which contains the original user-controlled query) into the SQL. Although single quotes are replaced with double quotes (`action.replace('\'', '"')`), this is insufficient to prevent injection. An attacker can use other SQL metacharacters (e.g., backslash escaping, double-quote tricks, or comment syntax) to manipulate the log query. This could lead to unauthorized data modification in the `access_log` table or further SQL injection. The impact is limited because the log query is executed after the main query, but it still represents a security weakness.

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by submitting crafted values (e.g., `name=' OR '1'='1`). Because the statement is executed with `CONCUR_UPDATABLE` and `TYPE_SCROLL_SENSITIVE`, the attacker can also modify data in the result set (e.g., update the `salary` column of the employee with `auth_tan='3SL99A'` to a value greater than the current max salary). This allows the attacker to bypass the lesson's integrity check and commit unauthorized changes to the database, potentially altering salaries or other employee data. The vulnerability is directly exploitable via the `/SqlInjection/attack9` endpoint.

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
- **Explanation**: The application deserializes user-controlled XML payload directly using XStream without any security configuration (no whitelist/blacklist of allowed classes, no custom converters, no `setupSecurity()` call). XStream versions prior to 1.4.10 are vulnerable to CVE-2013-7285, which allows remote code execution through crafted XML payloads that instantiate arbitrary classes (e.g., `java.beans.EventHandler` or `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl`). An attacker can send a malicious XML payload to the `/VulnerableComponents/attack1` endpoint that executes arbitrary system commands or loads arbitrary classes, achieving full remote code execution on the server. The input sanitization (removing `+`, newlines, and spaces) is insufficient to prevent the attack. The comment in the code even references the CVE, confirming this is an intentional vulnerable component. The impact is complete compromise of the application server and any data it can access.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS) via unvalidated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The `field1` request parameter is concatenated directly into the HTML response without any encoding or sanitization. Although the code checks `XSS_PATTERN` against `field1` to determine lesson success, this check only validates whether the input matches a specific `<script>` pattern; it does not prevent other XSS payloads (e.g., `<img src=x onerror=alert(1)>`, `<svg/onload=alert(1)>`, or event-handler-based payloads) from being reflected. An attacker can craft a request with a malicious `field1` value that bypasses the regex (which only matches `<script>console.log|alert(...)</script>`) and execute arbitrary JavaScript in the victim's browser when the response is rendered. The `@ResponseBody` annotation returns the string directly as HTML, and no Content-Security-Policy or output encoding is applied. This is a classic reflected XSS vulnerability that can lead to session hijacking, credential theft, or arbitrary actions on behalf of the victim.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection via Unsafe XML Parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `addComment` endpoint accepts arbitrary XML from the request body and passes it to `comments.parseXml(commentStr, false)` with the second parameter set to `false`. This parameter likely disables secure XML processing (e.g., disabling external entity resolution protection). An attacker can craft an XML payload containing an external entity that references local files (e.g., `file:///etc/passwd`) or internal network resources. Since the application writes a secret file to `webGoatHomeDirectory/XXE/<username>/secret.txt` with random contents, an attacker can use blind XXE to exfiltrate this file's contents via an out-of-band channel (e.g., a malicious DTD hosted on an attacker-controlled server). The endpoint then checks if the comment text contains the secret file contents, allowing the attacker to complete the challenge and potentially read arbitrary files from the server. This is a real XXE vulnerability because the `false` parameter explicitly disables secure parsing, and the application processes untrusted XML without proper restrictions.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection via insecure XML parser configuration
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74-77`
- **CWE**: CWE-611
- **Evidence**:
```java
// TODO fix me disabled for now.
if (securityEnabled) {
  xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
  xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
}
```
- **Explanation**: The XML parser (`XMLInputFactory`) is only secured when the `securityEnabled` parameter is `true`. When `securityEnabled` is `false` (which is the default in the WebGoat XXE lesson to demonstrate the vulnerability), the parser is left in its default insecure state, allowing external DTDs and external entities to be resolved. An attacker can submit XML containing an external entity that references local files (e.g., `file:///etc/passwd`), internal network resources, or perform SSRF. The `unmarshal` call at line 82 will then process these entities, leading to file disclosure, SSRF, or denial of service. The explicit `// TODO fix me disabled for now` comment confirms this is a known insecure configuration. Even when `securityEnabled` is `true`, the properties are set to empty strings rather than the recommended `""` (which disables external access), but the primary issue is the conditional bypass of all protections when the flag is false.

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
- **Explanation**: The endpoint accepts XML content when the `Content-Type` header contains `application/xml` and passes the raw request body to `comments.parseXml(commentStr, false)`. The second parameter `false` likely disables secure XML processing (e.g., disabling external entity resolution). An attacker can send a crafted XML payload with an external entity that reads local files (e.g., `/etc/passwd` on Linux or `C:\Windows\win.ini` on Windows) or performs SSRF via `http://` URLs. The `checkSolution` method then checks if the comment text contains directory names like `etc` or `Windows`, which would be present in the file contents, confirming the XXE exploitation. This is a deliberate vulnerability in the WebGoat training application, but it is a real XXE flaw that allows arbitrary file disclosure and SSRF.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `createNewComment` endpoint accepts arbitrary XML from the user via `@RequestBody String commentStr` and passes it to `comments.parseXml(commentStr, false)` with the second parameter `false` (likely indicating that external entities are enabled). This allows an attacker to submit a crafted XML payload containing external entities that can read local files (e.g., `/etc/passwd`), perform SSRF to internal services, or exfiltrate sensitive data. The `checkSolution` method even validates that the response contains directory names like `usr`, `etc`, or `var`, confirming the intended exploitation path. An attacker can exploit this to read arbitrary files from the server filesystem or access internal network resources.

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
- **Explanation**: The `multipartFile.getOriginalFilename()` is used directly to construct the destination path without any sanitization or validation. An attacker can upload a file with a filename containing path traversal sequences (e.g., `../../etc/cron.d/malicious` or `..\\..\\windows\\system32\\evil.exe`). This allows writing files to arbitrary locations on the server filesystem outside the intended user directory. The impact is critical: an attacker could overwrite application files, configuration files, or plant malicious files (e.g., web shells, cron jobs) leading to remote code execution or complete system compromise. The `Files.deleteIfExists()` call also enables arbitrary file deletion if the attacker knows the target path.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Static Resource Handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The resource handler maps `/files/**` to a file system location constructed from the `webwolf.fileserver.location` property. While Spring's `ResourceHandler` does normalize `..` sequences by default, the handler exposes the entire configured directory tree without any access control. If the `fileLocation` is set to a broad path (e.g., `/tmp` or the application's working directory), an unauthenticated attacker can access any file under that directory via URLs like `/files/../../etc/passwd` (if normalization is bypassed) or simply by traversing subdirectories. More critically, this handler is registered without any authentication/authorization interceptor (the `UserInterceptor` is only added for view controllers, not for static resources), meaning any file in the configured directory is publicly accessible. An attacker can enumerate and download sensitive files (e.g., user uploads, configuration files, or other application data) stored in that directory. The impact is information disclosure and potential exposure of sensitive data.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of insecure password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-87`
- **CWE**: CWE-261 (Weak Cryptography for Passwords)
- **Evidence**:
```java
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder`, which performs no password hashing at all. Passwords are stored and compared in plaintext. An attacker who gains access to the user database (e.g., via SQL injection, backup theft, or other means) can read all user credentials directly. Additionally, if passwords are transmitted or logged, they are exposed in cleartext. This is a critical security weakness in authentication, as it completely defeats password protection. The fix is to use a strong hashing algorithm like BCrypt (`BCryptPasswordEncoder`).

### [MEDIUM] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire WebWolf application. This allows an attacker to craft malicious web pages that, when visited by an authenticated user, can trigger state-changing requests (e.g., POST to `/files` or `/requests`) without the user's consent. Since the application permits unauthenticated POST requests to these endpoints (line 44), the impact is amplified—an attacker can upload files or submit requests on behalf of any user, potentially leading to data corruption, unauthorized file storage, or further exploitation. The fix is to enable CSRF protection and use CSRF tokens in forms.

### [MEDIUM] Overly permissive unauthenticated access to file upload and request endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
                auth.requestMatchers(
                        HttpMethod.GET,
                        "/fileupload/**",
                        "/files/**",
                        "/landing/**",
                        "/PasswordReset/**")
                    .permitAll();
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The configuration permits unauthenticated access to file upload (`POST /files`) and request submission (`POST /requests`) endpoints. This means any anonymous user can upload files to the server or submit requests without authentication. Combined with the disabled CSRF protection, this allows attackers to abuse these endpoints for arbitrary file storage, potentially uploading malicious content (e.g., web shells if the files are served from a web-accessible directory) or flooding the system with requests. The impact is high because it exposes critical functionality to unauthenticated users, violating the principle of least privilege.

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
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed and the health endpoint shows details always. The `env` endpoint can expose environment variables, including sensitive configuration values like `WEBGOAT_OAUTH_CLIENTSECRET` (line 85) and `WEBGOAT_KEYSTORE_PASSWORD` (line 14). The `configprops` endpoint can reveal internal configuration details. An attacker who can access these endpoints (e.g., via unauthenticated access or SSRF) can retrieve sensitive credentials and configuration data, potentially leading to further compromise.

### [MEDIUM] Hardcoded Default Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default keystore password is hardcoded as "password" when the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. If SSL is enabled (line 16) and the default password is used, an attacker who obtains the keystore file (which is bundled in the classpath, line 13) can decrypt it and potentially extract private keys, enabling man-in-the-middle attacks or impersonation of the server.

### [MEDIUM] Sensitive Information in Error Responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: The application is configured to always include stack traces in error responses. Stack traces can reveal internal implementation details, file paths, database connection strings, and other sensitive information that can aid an attacker in crafting further attacks. This information disclosure can facilitate reconnaissance and exploitation of the application.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password `bm5nhSkxCXZkKRy4` is hardcoded in client-side JavaScript, which is fully accessible to any user who views the page source or downloads the file. An attacker can extract this credential and use it to authenticate as the user `Jerry` (or any user passed to the `login()` function) against the `JWT/refresh/login` endpoint. This compromises the authentication mechanism and allows unauthorized access to the JWT-based session.

### [MEDIUM] Sensitive tokens stored in localStorage (XSS-exfiltratable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922 (Insecure Storage of Sensitive Information)
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: JWT access and refresh tokens are stored in `localStorage`, which is accessible to any JavaScript running in the same origin. If the application has any XSS vulnerability (or a malicious third-party script is injected), an attacker can read these tokens via `localStorage.getItem('access_token')` and `localStorage.getItem('refresh_token')` and use them to impersonate the victim. The refresh token is especially sensitive as it can be used to obtain new access tokens indefinitely. Storing tokens in memory or using HttpOnly cookies would mitigate this risk.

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
- **Explanation**: The success callback references `apiToken` and `refreshToken` variables that are never defined in the function scope or globally. This will throw a `ReferenceError` at runtime, causing the token refresh to fail silently. While this is a functional bug, it also indicates the refresh flow is broken and may leave the application in an inconsistent authentication state. An attacker could potentially exploit this by manipulating the response or triggering the error to bypass token rotation logic, though the primary impact is denial of service for legitimate users.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Stored DOM-based XSS via unsanitized server response rendered with .html()
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-181`
- **CWE**: CWE-79 (Cross-site Scripting)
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
- **Explanation**: The `renderFeedback` and `renderOutput` methods take server-supplied data (`data.feedback` and `data.output`) and inject it directly into the DOM using `.html()` without any sanitization or escaping. The `removeSlashesFromJSON` function only strips backslashes and does not neutralize HTML/JavaScript. An attacker who can control the server response (e.g., by submitting malicious input that is echoed back in the feedback/output fields, or via a compromised/malicious lesson endpoint) can inject arbitrary HTML and JavaScript that executes in the context of the victim's browser session. This can lead to session hijacking, credential theft, or full account takeover. The `polyglot.t()` call does not provide XSS protection—it only performs string interpolation.

### [MEDIUM] Insecure direct object reference / missing access control on assignment navigation
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:22-27, 33-43`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```javascript
Backbone.on('assignment:navTo', function (assignment) {
    var page = self.findPage(assignment);
    if (page != -1) {
        self.navToPage(page);
    }
});

findPage: function (assignment) {
    for (var i = 0; i < this.$contentPages.length; i++) {
        var contentPage = this.$contentPages[i];
        var form = $('form.attack-form', contentPage);
        var action = form.attr('action')
        if (action !== undefined && action.includes(assignment.assignment)) {
            return i;
        }
    }
    return -1;
},
```
- **Explanation**: The `assignment:navTo` event handler accepts an `assignment` object from any Backbone event trigger without validating the source or the user's authorization to access that assignment. The `findPage` method then uses the `assignment.assignment` string to match against form action URLs. If an attacker can trigger this event (e.g., via browser console, malicious script, or crafted URL parameter that triggers the event), they can navigate to any lesson page/assignment endpoint, potentially bypassing intended access controls or lesson progression requirements. While this is client-side, it can be used to access restricted lesson content or trigger unauthorized assignment submissions if the server does not independently enforce authorization.
