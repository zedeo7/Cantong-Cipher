# CTZIP Windows 代码签名说明

日期：2026-12-26。本文说明 **CTZIP 0.4.0-native** Windows 可执行文件所附的 Authenticode 签名，以及它的信任边界。

## 当前签名

- 签名对象：`bin/CTZIP.exe`（原生 GUI）、`bin/ctzip-windows-amd64.exe`（CLI；发行包中为 `cli/ctzip.exe`）。
- 签名类型：Windows Authenticode，PE 内嵌 PKCS#7 签名；摘要算法 SHA-256；包含 RFC 3161 时间戳（DigiCert 时间戳响应器）。
- 证书：`certs/CTZIP-Dev-CodeSigning.cer`（DER 编码，公钥证书；私钥只保存在签名机器的 `Cert:\CurrentUser\My` 证书存储中，**没有**写入仓库或发行包）。
- 证书主题：`CN=CTZIP Development Code Signing, O=Cantong Cipher Project, C=CN`。
- 证书 SHA-1 指纹（thumbprint）：`EB4D106DA58F0B4B9301B584ECF2DE68BA48F110`。
- 有效期：2026-12-26 至 2029-12-26。
- 用途：Code Signing（扩展密钥用法 `1.3.6.1.5.5.7.3.3`），RSA 3072。

**这是一个项目自签的开发用代码签名证书。** 它不在 Windows 公开信任根中；使用 `Get-AuthenticodeSignature` 时会看到签名者证书正确、时间戳存在，但状态可能为 `UnknownError` / “A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider”。SmartScreen 仍可能显示“未知发布者”。公开可信的普通代码签名证书需要由受信任 CA 完成组织/个人身份验证后签发（或通过 EV/云签名服务取得），本仓库不能自行生成那种信任。

## 验证

在 Windows PowerShell 中：

```powershell
Get-AuthenticodeSignature .\CTZIP.exe | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
(Get-FileHash .\CTZIP.exe -Algorithm SHA256).Hash
```

或直接查看证书：

```powershell
certutil -dump .\certs\CTZIP-Dev-CodeSigning.cer
```

`Get-AuthenticodeSignature` 的 `Status` 是信任链判定。自签证书未列入信任根时，这个状态不会变成 `Valid`；这不等于签名数据不存在。可检查 `SignerCertificate.Thumbprint` 是否为上面的指纹、`TimeStamperCertificate` 是否存在，并与本仓库发布的 SHA-256 表比对。

若希望自己的 Windows 用户信任该证书，可由用户自行决定是否将 `CTZIP-Dev-CodeSigning.cer` 导入当前用户的信任根/受信任发布者存储。该操作只影响进行导入的用户配置文件；导入前请确认证书指纹与来源，且妥善保护私钥。项目不会自动安装或修改系统信任设置。

## 重新签名

私钥只存在于创建证书的 Windows 用户证书存储中；在其他机器上需使用自己的代码签名证书。

```powershell
powershell -ExecutionPolicy Bypass -File .\cantong-cipher\scripts\sign-windows.ps1
```

脚本默认使用上述证书指纹，对 `bin/CTZIP.exe` 与 `bin/ctzip-windows-amd64.exe` 签名；会使用时间戳服务器。可通过 `-Thumbprint` 与 `-TimestampServer` 覆盖参数。

签名会改变 PE 文件字节与 SHA-256。重新打包发行 ZIP 后，需同步更新 `bin/SHA256SUMS-ctzip.txt`、ZIP 内的 `SHA256SUMS.txt` 以及 `DESKTOP.md` 中列出的哈希。

## 当前签名的 SHA-256（签名后）

| 文件 | 字节 | SHA-256 |
|---|---:|---|
| `CTZIP.exe` | 14,922,784 | `8f6fd30d1380743c5f538dcec9c65b562841130f76ae0d44a77d1bf45073c99e` |
| `ctzip-windows-amd64.exe` | 10,508,320 | `4d715ecdbc938e27fc67dbbf678d034748fce877627a6ad175452b121657a6c9` |
| `release/CTZIP-0.4.0-windows-x64.zip` | 10,132,768 | `0a477a050c1eeb216da048e04d04177c953c1545fbbd2e440b3e86d3ebe8c5ee` |

时间戳响应器：`CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1, O="DigiCert, Inc.", C=US`。

## 仍待完成

- 公开可信 CA 签发的代码签名证书（需真实身份/组织验证；当前项目自签）。
- 更完整的签名策略/密钥轮换与备份流程；当前私钥留在本机当前用户证书存储。
- 对签名后构建的完整人工 GUI 验收（既有功能测试与真实窗口测试见 `DESKTOP.md`）。
