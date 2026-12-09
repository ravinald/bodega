#!/usr/bin/env bash
# Recaptures the request bodies under npm11/, twine6/ and maven39/ from the
# native clients, against capture.py. Run from this directory:
#
#   ./capture.sh
#
# Needs npm 11, python3 (twine 6 is installed into a scratch venv) and Java
# 17+ (Maven 3.9.9 is downloaded from archive.apache.org and checked against
# its published sha512). The token is a fixed test string; no request leaves
# 127.0.0.1 except the two downloads.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
port=18731
token=bodega_ak_capturetoken
trap 'kill "${srv:-0}" 2>/dev/null || true; rm -rf "$work"' EXIT

serve() {
	rm -rf "${here:?}/$1"
	mkdir -p "$here/$1"
	python3 -I "$here/capture.py" "$here/$1" "$port" &
	srv=$!
	sleep 1
}
stop() { kill "$srv"; wait "$srv" 2>/dev/null || true; }

# npm 11: one scoped and one unscoped package.
serve npm11
for pkg in "@bodega-test/widget" "bodega-widget"; do
	dir="$work/npm-$(basename "$pkg")"
	mkdir -p "$dir"
	printf '{"name":"%s","version":"1.0.0","description":"publish fixture","main":"index.js","bin":{"%s":"index.js"},"dependencies":{"left-pad":"^1.3.0"}}\n' \
		"$pkg" "$(basename "$pkg")" >"$dir/package.json"
	printf '#!/usr/bin/env node\nconsole.log("widget");\n' >"$dir/index.js"
	printf '//127.0.0.1:%s/npm/:_authToken=%s\n' "$port" "$token" >"$dir/.npmrc"
	(cd "$dir" && npm publish --registry "http://127.0.0.1:$port/npm/" --access public --userconfig "$dir/.npmrc" --no-provenance)
done
npm --version >"$here/npm11/VERSION"
stop

# twine 6: a wheel and an sdist of one release.
serve twine6
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install --quiet 'twine==6.1.0' 'build==1.2.2.post1'
mkdir -p "$work/py/src/bodega_widget"
printf '[build-system]\nrequires = ["setuptools>=69"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "bodega-widget"\nversion = "1.0.0"\ndescription = "publish fixture"\n' \
	>"$work/py/pyproject.toml"
printf 'VALUE = 1\n' >"$work/py/src/bodega_widget/__init__.py"
"$work/venv/bin/python" -m build --outdir "$work/py/dist" "$work/py"
"$work/venv/bin/twine" upload --non-interactive --repository-url "http://127.0.0.1:$port/pypi/legacy/" \
	-u __token__ -p "$token" "$work/py/dist/"*
"$work/venv/bin/twine" --version | head -1 >"$here/twine6/VERSION"
stop

# Maven 3.9: mvn deploy of a jar with a sources classifier.
serve maven39
mvnv=3.9.9
curl -fsSL -o "$work/maven.tgz" "https://archive.apache.org/dist/maven/maven-3/$mvnv/binaries/apache-maven-$mvnv-bin.tar.gz"
want="$(curl -fsSL "https://archive.apache.org/dist/maven/maven-3/$mvnv/binaries/apache-maven-$mvnv-bin.tar.gz.sha512" | cut -d' ' -f1)"
got="$(shasum -a 512 "$work/maven.tgz" | cut -d' ' -f1)"
[ "$want" = "$got" ] || { echo "maven tarball sha512 mismatch" >&2; exit 1; }
tar -xzf "$work/maven.tgz" -C "$work"
mkdir -p "$work/mvn/src/main/java/org/example/bodega"
printf 'package org.example.bodega;\npublic class Widget {}\n' >"$work/mvn/src/main/java/org/example/bodega/Widget.java"
cat >"$work/mvn/pom.xml" <<POM
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example.bodega</groupId>
  <artifactId>widget</artifactId>
  <version>1.0.0</version>
  <packaging>jar</packaging>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  <distributionManagement>
    <repository><id>bodega</id><url>http://127.0.0.1:$port/maven/</url></repository>
  </distributionManagement>
  <build><plugins><plugin>
    <groupId>org.apache.maven.plugins</groupId><artifactId>maven-source-plugin</artifactId><version>3.3.1</version>
    <executions><execution><id>attach-sources</id><goals><goal>jar-no-fork</goal></goals></execution></executions>
  </plugin></plugins></build>
</project>
POM
cat >"$work/settings.xml" <<SET
<settings><servers><server><id>bodega</id><username>ci</username><password>$token</password></server></servers></settings>
SET
"$work/apache-maven-$mvnv/bin/mvn" -q -B -s "$work/settings.xml" -Dmaven.repo.local="$work/m2" -f "$work/mvn/pom.xml" deploy
echo "$mvnv" >"$here/maven39/VERSION"
stop
