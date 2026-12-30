# Route 在线可信目录

本页约定 `route://id/…` 的一种可选解析方式。使用 [Route-SDK v1.0.0-pre.3](https://github.com/R-Open-Source/Route-SDK/releases/tag/v1.0.0-pre.3) 现有的地址簿和 Route/1 调用即可接入，C ABI 保持 v1。部署方自行提供服务。应用可以独立实现，也可使用 [Reign 的部署方案](https://github.com/R-Open-Source/Reign/blob/v0.5.0-pre.3/docs/deployment.md#在线可信目录)。

## 首次配对

设备用 SDK 生成密钥，向管理员交付经过核对的公钥。通过受信渠道绑定以下公开信息，并在受保护的存储中保留设备私钥和最高版本记录。

| 信息 | 用途 |
| --- | --- |
| 永久 ID | 标识同一信任域中的业务入口，区分大小写 |
| 签发公钥 | 由地址簿验证返回的设备密文 |
| 目录直连 URI 和目录 TLS 根 | 找到并验证固定的查询入口，例如 `route://dir.example.org:8790` |
| 业务 TLS 根 | 认证密文指定的业务服务，可与目录使用同一部署根，两个监听使用独立证书名称 |

目录必须在原业务入口停用后仍然可达。禁止从待查 ID 递归解析目录自身。目录地址可以通过稳定 DNS 或四层 TCP 转发指向新主机。永久 ID 和设备公钥标识都是公开选择器，不授予业务权限。

## 查询约定

每次按 ID **建立新业务连接前**创建独立的 Route 直连会话。目录连接不带业务地址簿、业务凭据或业务令牌，也不启用递归查询。保留部署方预置的 TLS 信任根，验证服务名 `directory.route.invalid`。该名称用于证书校验，实际拨号使用已核验的目录 URI。

| 步骤 | 取值 |
| --- | --- |
| 传输 | 客户端角色，TCP + TLS 1.3，ALPN `route/1`。参考部署使用 AES-256-GCM |
| 目录 AUTH | `scheme` 为 `route-directory-v1`，`proof` 为 `add_device` 返回的 16 字节原始 `kid` |
| 调用 | `service_id=directory`，`api_major=1`，`operation=resolve`，`mode=unary`，`codec=json`，`protection=transport` |
| 请求 | 一条 UTF-8 JSON 消息，仅含裸 ID，例如 `{"id":"7KMP4WQ8NX2B9RDF"}`，最多 128 字节 |
| 响应 | 一条 UTF-8 JSON 消息，仅含原 ID 与面向该设备的密文，例如 `{"id":"7KMP4WQ8NX2B9RDF","address":"route://enc/v1/…"}`，最多 4096 字节。示意值不可直接使用 |
| 限制 | 每个目录会话仅查询一次，不传上下文、空间提示、幂等键或账号信息。参考调用预算 4000 毫秒，计入整体建连超时 |

拒绝错误 ID、重复字段、多余字段、多条消息、明文地址、重定向或替换信任材料。关闭目录连接后，通过设备地址簿验证并安装返回的密文。更新最高版本时原子拒绝版本回退、同版冲突和已撤销版本。查询超时、验证或写入失败时停止本次建连，禁止改用旧缓存、原始配对密文或直连地址。

## Rust 与 C 接入

- Rust 应用在 [`EndpointDirectory::lookup`](../src/address.rs) 中实现以上查询。使用与业务 `AddressClient` 共享的 `AddressBook`，先调用 `book.install(id, &encrypted).await`，保存验证通过的 `VersionMark` 后再返回密文。业务客户端设置 `book`、`expected_id` 和 `directory`，使用 `route://id/…` 拨号。[完整客户端示例](https://github.com/R-Open-Source/Reign/blob/v0.5.0-pre.3/crates/reign-client/src/directory.rs)包含超时和持久化回调。
- C 或其他语言使用 [ABI 命令](abi.md#route-addresses)。从 `ROUTE_ADDRESS` 的 `add_device` 结果解码无填充 Base64url，得到目录连接需要的原始 `kid`。用独立的 `ROUTE_CONNECT` 与一次短调用取得响应。执行 `install` 时传入本地预期的 ID，持久化成功后才以原 ID、`address_book` 和 `expected_id` 发起业务连接。跨重启时先 `restore`，再查询和安装。
- 已建立的业务连接可以复用多个调用和流。每个数据帧无需查询目录。切换地址时客户端在下一次建连时取新配置，应用自行决定何时断开旧连接及是否安全重试。

## 服务端更新

只有管理面可登记、撤销公钥或切换业务入口。先确认新入口可达，再发布与之匹配的目标、证书和更高版本。可以按设备缓存签发结果，入口、叶证书或有效期变化时使缓存失效。并发查询应在重新签发前再次检查当前记录。只对已登记的公钥签发，不能让查询者提供替换公钥或任意拨号目标。

目录能看到 ID、设备标识和访问时间。业务入口在设备密文中，实际网络连接仍可能暴露 DNS、IP 和端口。停止分发新配置不能擦除已交付的离线密文或关闭在线会话。丢失设备还应撤销相应的业务授权。
