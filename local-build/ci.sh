#!/usr/bin/env bash
# ============================================================================
# smali（fork）+ dexpatcher 模块 的云端流水线分步脚本
#
# 从 DexPatcher 仓库的 local-build/ci.sh 抄来，只改了「产物路径」与
# 「版本号来源」两处（本仓是多模块，产物在 dexpatcher/build/ 下）。
#
# 为什么要有这个文件：CNB 的 `script:` 由 /bin/sh(dash) 执行，dash 不支持
# `set -o pipefail`。`.cnb.yml` 没有指定 shell 的字段，所以 YAML 里只写一行
# `bash local-build/ci.sh <step>`，逻辑放这里。本地也能直接跑同一条命令。
#
#   bash local-build/ci.sh toolchain # 兜底装 JDK / unzip（镜像里通常没有）
#   bash local-build/ci.sh build     # 编译 + 跑单测
#   bash local-build/ci.sh verify    # 校验产物 jar（类清单 + pom 依赖）
#   bash local-build/ci.sh publish   # 推制品库（需 CNB_PUBLISH=1 显式授权）
#
# 发布策略同 xCrash：**版本号是不可变契约**，默认只验证不发布。
# 覆盖同名版本会让下游在不知情的情况下拿到内容不同的包。
#
# 令牌：CNB_TOKEN（云端由平台注入，带 registry-package:rw）/ 本地
# gradle.properties 的 cnbArtifactsGradlePassword。
# ============================================================================
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
# 版本号/坐标的单一数据源 = dexpatcher/version.env（与 DexPatcher 仓库同一份）。
# ⚠️ 不是根 build.gradle 的 `version = '3.0.10'` —— 那是上游 smali 的版本。
. "$HERE/../dexpatcher/version.env"
# dexlib2 的版本 = 根 build.gradle 的 `version = '3.0.10'`（上游 smali 的版本号）。
# 从那里抽，避免两处各写一份（抽不到即退出，别默默用空值）。
DEXLIB2_VERSION=$(sed -n "s/^version = '\(.*\)'$/\1/p" "$REPO/build.gradle" | head -1)
[ -n "$DEXLIB2_VERSION" ] || { echo "❌ 抽不到根 build.gradle 的 version"; exit 1; }

step="${1:-}"

# 中文测试方法名在 LANG 为空（POSIX/ASCII）的容器里会让测试 JVM 写报告文件失败
# （文件名里的中文变成 ????），Gradle 随后报 "No such file or directory"。
# 与 locale 无关的确定性做法：进容器先设 UTF-8 locale。
export LANG="${LANG:-C.UTF-8}"
export LC_ALL="${LC_ALL:-C.UTF-8}"
case "$LANG" in *[Uu][Tt][Ff]-8) : ;; *) export LANG=C.UTF-8 LC_ALL=C.UTF-8 ;; esac

cd "$REPO"

case "$step" in

toolchain)
    # ubuntu:24.04 不带 JDK。本仓上游是 Java 8 目标 + 我们的模块是 Kotlin 17，
    # 用 JDK 17 能同时编（javac 的 -source/-target 8 只是告警）。
    # 不另做缓存镜像（装包只要十几秒，比维护一份 docker:cache 划算）。
    # 这一步只在缺东西时才真的 apt。
    need=""
    command -v java >/dev/null 2>&1 || need="$need openjdk-17-jdk-headless"
    command -v unzip >/dev/null 2>&1 || need="$need unzip"
    command -v curl >/dev/null 2>&1 || need="$need curl ca-certificates"
    if [ -n "$need" ]; then
        echo "=== 安装：$need ==="
        apt-get update -qq
        # --force-confold/-def：容器里 /etc/localtime 是只读挂载，tzdata 的 postinst
        # 会 mv 失败并拖垮整个 dpkg（xCrash `.cnb/cache.dockerfile` 踩过）。
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            -o Dpkg::Options::="--force-confdef" \
            -o Dpkg::Options::="--force-confold" $need
        rm -rf /var/lib/apt/lists/*
    fi
    java -version 2>&1 | head -3
    echo "✅ 工具链就绪"
    ;;

build)
    echo "=== 编译 + 单测（dexpatcher $VERSION）==="
    # 只跑 :dexpatcher 的测试（上游 smali/dexlib2 自己的测试要 mockito / 真实 dex
    # 夹具，与本模块无关；dexlib2 的编译由 project(':dexlib2') 依赖带起来）。
    # generatePomFileFor*：verify 要校验 pom，顺带在 build 阶段生成
    # （publish 任务会自己再生成一次，这里只是为了让 verify 不依赖网络）。
    ./gradlew --no-daemon clean \
        :dexpatcher:test :dexpatcher:jar :dexpatcher:generatePomFileForMavenPublication \
        :dexlib2:jar :dexlib2:generatePomFileForMavenJavaPublication
    ;;

verify)
    JAR="dexpatcher/build/libs/dexpatcher-$VERSION.jar"
    [ -f "$JAR" ] || { echo "❌ 没产出 jar：$JAR"; exit 1; }

    echo "=== 产物：$(basename "$JAR") ($(du -b "$JAR" | cut -f1) bytes) ==="
    echo
    echo "--- 公开类（应含 dexpatcher 下的入口对象）---"
    unzip -Z1 "$JAR" | grep '^dexpatcher/.*\.class$' | grep -v '\$' | sort | head -40

    echo
    echo "--- 不许沾 Android ---"
    # 本库刻意只依赖 java.* / kotlin stdlib / dexlib2，无 import android.*。
    # 一旦引入 Android 依赖，java-library 就编不过了；这里再守一道「产物里没有 android 类」。
    if unzip -Z1 "$JAR" | grep -q '^android/'; then
        echo "❌ jar 里出现了 android/ 下的类"; exit 1
    fi
    echo "  ✅ 产物里没有 android/* 类"

    echo
    echo "--- pom 依赖（应只有 dexlib2 + kotlin-stdlib）---"
    POM="dexpatcher/build/publications/maven/pom-default.xml"
    [ -f "$POM" ] || { echo "❌ 没产出 pom：$POM"; exit 1; }
    deps=$(grep -o '<artifactId>[^<]*</artifactId>' "$POM" | sed 's|</\?artifactId>||g' | tail -n +2 | sort -u)
    echo "$deps" | sed 's/^/    · /'
    # 用「前缀匹配」而不是 `grep -qx` 精确匹配：kotlin 的 stdlib 会有
    # kotlin-stdlib / kotlin-stdlib-jdk8 / kotlin-stdlib-common 等变体，
    # 精确匹配一旦插件把它们拆出来就会误报（review 提醒过）。
    for want in dexlib2 kotlin-stdlib; do
        printf '%s\n' "$deps" | grep -q "^$want" || { echo "❌ pom 里缺依赖 $want"; exit 1; }
    done
    echo "  ✅ 依赖清单一致"

    echo
    echo "--- dexlib2 也必须发（dexpatcher 的 pom 依赖它）---"
    JAR2="dexlib2/build/libs/dexlib2-$DEXLIB2_VERSION.jar"
    [ -f "$JAR2" ] || { echo "❌ 没产出 jar：$JAR2"; exit 1; }
    echo "  ✅ $(basename "$JAR2") ($(du -b "$JAR2" | cut -f1) bytes)"
    # pom 里写的 dexlib2 坐标（group:artifact:version）必须与真发出去的那个一致
    grep -q "<groupId>$GROUP_ID</groupId>" "$POM" \
        || { echo "❌ pom 里 dexlib2 的 groupId 不是 $GROUP_ID"; exit 1; }
    grep -q "<version>$DEXLIB2_VERSION</version>" "$POM" \
        || { echo "❌ pom 里的 dexlib2 版本不是 $DEXLIB2_VERSION"; exit 1; }
    echo "  ✅ pom 依赖 $GROUP_ID:dexlib2:$DEXLIB2_VERSION"

    echo
    echo "--- 坐标（须等于 dexpatcher/version.env）---"
    grep -E '<(groupId|artifactId|version)>' "$POM" | head -3
    grep -q "<version>$VERSION</version>" "$POM" || { echo "❌ pom 版本号与 VERSION 不一致"; exit 1; }
    grep -q "<groupId>$GROUP_ID</groupId>" "$POM" || { echo "❌ pom groupId 与 GROUP_ID 不一致"; exit 1; }
    echo "  ✅ $GROUP_ID:$ARTIFACT_ID:$VERSION"
    ;;

publish)
    if [ "${CNB_PUBLISH:-}" != "1" ]; then
        echo "⏭️  跳过发布（未设 CNB_PUBLISH=1）"
        echo "   本次只验证构建，没有动制品库。"
        echo "   确需发布：CNB_PUBLISH=1 bash local-build/ci.sh publish"
        exit 0
    fi
    if [ -z "${CNB_TOKEN:-}" ] && ! grep -q '^cnbArtifactsGradlePassword=' "$REPO/gradle.properties" 2>/dev/null; then
        echo "❌ 没有令牌：CNB_TOKEN（云端注入）或 gradle.properties 的 cnbArtifactsGradlePassword"
        exit 1
    fi
    echo "=== 发布 $GROUP_ID:$ARTIFACT_ID:$VERSION → maven-libs ==="
    # ⚠️ 制品的**版本号是不可变契约**（制品库也禁止覆盖：PUT 已存在的版本 → 409 Conflict）。
    #    dexlib2 的版本号来自根 build.gradle（上游的 `3.0.10`）—— 上游不变它就不变，
    #    也就是说 dexlib2 **只在第一次**（0.2.0 那次）发；之后 dexpatcher 发新版时
    #    dexlib2:3.0.10 已经在制品库里了 → 再 :dexlib2:publish 会 409。
    #    ⇒ 先探一下：已在就不发它（否则整条 publish 会失败）。
    #    （实测 2026-12-23 发 0.2.1 时踩到：`Could not PUT ... dexlib2-3.0.10.jar ... 409 Conflict`）
    DEXLIB2_BASE="https://maven.cnb.cool/zzgs219/maven-libs/-/packages/$(echo "$GROUP_ID" | tr '.' '/')/dexlib2/$DEXLIB2_VERSION"
    DEXLIB2_CODE=$(curl -s -m 20 -o /dev/null -w "%{http_code}" \
        "$DEXLIB2_BASE/dexlib2-$DEXLIB2_VERSION.pom" || echo 000)
    if [ "$DEXLIB2_CODE" = "200" ]; then
        echo "  ⏭️  dexlib2:$DEXLIB2_VERSION 已在制品库（HTTP 200）→ 跳过它（版本号是契约，不能覆盖）"
        TARGETS=":dexpatcher:publish"
    else
        echo "  dexlib2:$DEXLIB2_VERSION 还不在制品库（HTTP $DEXLIB2_CODE）→ 一起发"
        TARGETS=":dexlib2:publish :dexpatcher:publish"
    fi
    ./gradlew --no-daemon $TARGETS
    echo
    echo "=== 回读制品库确认可拉 ==="
    for a in "$ARTIFACT_ID:$VERSION" "dexlib2:$DEXLIB2_VERSION"; do
        art="${a%%:*}"; ver="${a##*:}"
        BASE="https://maven.cnb.cool/zzgs219/maven-libs/-/packages/$(echo "$GROUP_ID" | tr '.' '/')/$art"
        echo "--- $GROUP_ID:$art ---"
        curl -s -m 30 "$BASE/maven-metadata.xml" | grep -E '<version>|<latest>' || true
        curl -s -m 30 -o /dev/null -w "  pom  HTTP %{http_code}\n" "$BASE/$ver/$art-$ver.pom"
        curl -s -m 30 -o /dev/null -w "  jar  HTTP %{http_code}\n" "$BASE/$ver/$art-$ver.jar"
    done
    ;;

*)
    echo "用法: bash local-build/ci.sh {toolchain|build|verify|publish}"
    exit 2
    ;;
esac
