# pgate · 微验 v2 门禁 dylib

## 协议（对称管道，已用真实接口验证）

```
请求: hex( RC4( b64custom( RC4(plain, "dwq05IbO"), ALPHABET ), "ThptgLUsqnq" ) )
响应: RC4( b64custom_decode( RC4(hex, "ThptgLUsqnq"), ALPHABET ), "dwq05IbO" ) -> JSON
ALPHABET = qOGEXW7cKjpw39dJHRfQgD2xyke0tB5nMFo8sPzCNbaU_r1-vTiV6YZLSuAI4mhl
```

登录成功后按服务端返回的三个自定义 check（5pab0v / ciwekj / itarkr）做 MD5 校验；
时间偏差 >30s 时服务端返回 code=105，dylib 会用服务端时间自动重试一次。

## 在 GitHub 上编译

1. 新建一个仓库（私有即可），把本目录结构和 `.github/workflows/build-gate.yml` 一起推上去；
2. 仓库 → Actions → `build-pgate` → Run workflow；
3. 跑完在 Artifacts 里下载 `pgate`，得到 `pgate.dylib`；
4. 把 `pgate.dylib` 发回来，我做注入（加 LC_LOAD_DYLIB + 重算 MobileStore 页摘要）并出包。

## 参数

全部在 `gate/config.h`。默认填的是你发来的例子里那套值；如果服务器侧不是这套，改这里重新跑一次 Action 即可，不用改代码。

## 行为

- `GATE_MODE_OBSERVE 1`：校验失败也放行，只写日志（建议第一版先用这个）；
- `GATE_MODE_OBSERVE 0`：强制模式，失败只能重试或退出；
- 到期时间取响应里的 `vip`（unix 秒）；本地有效期存 UserDefaults；
- 任何异常/网络失败都不会崩溃：直接走失败提示。

## 日志

`Documents/kgate.log`，同时 NSLog。装好后「文件」App 里能看到。

## 注意

- 客户端内置的 APPKEY / 公钥可被逆向提取，这是微验方案本身的属性，安全边界在服务端；
- 安全通道关闭时（X25519 公钥全 0）自动走 RC4。
