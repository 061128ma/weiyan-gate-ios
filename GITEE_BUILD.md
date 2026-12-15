# Gitee Go 云编译

仓库已包含 `.workflow/amazon-zalo.yml` 和 `work/amazon-pro/build_gitee.sh`。Gitee Go 使用 Linux 容器，不依赖 macOS：

1. 安装 `clang`、`lld` 和基础工具。
2. 下载 Theos 发布的 `iPhoneOS16.5.sdk`。
3. 交叉编译 arm64 的 `SceneFix.dylib`。
4. 处理 Zalo 品牌、注入 `CardGate.dylib` 与 `SceneFix.dylib`。
5. 用 Linux 版 `ldid` 重新签名并校验。
6. 将最终 `dist/AmazonPro-Zalo-CardGate-SceneFix.tipa` 上传到流水线制品。

## 推送并运行

```bash
git add .
git commit -m "Build Zalo TIPA with CardGate SceneFix on Gitee Go"
git remote add origin https://gitee.com/<用户名>/<仓库名>.git
git push -u origin master
```

如果默认分支是 `main`，将最后一行改为 `git push -u origin main`。流水线同时监听 `master` 和 `main`。

进入 Gitee 仓库的 **流水线 / Gitee Go**，打开 `Amazon Pro Zalo CardGate + SceneFix`，手动执行或直接推送触发。完成后在构建详情的制品区域下载 `AmazonPro-Zalo-CardGate-SceneFix.tipa`。

构建脚本会优先通过 `ghfast.top`、`gh-proxy.com` 下载 SDK 和 ldid，失败时再回退到 GitHub 原地址。

