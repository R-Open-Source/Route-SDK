# Route SDK

**v1.0.0-pre.2 · 预发布**　[下载静态库](https://github.com/R-Open-Source/Route-SDK/releases/tag/v1.0.0-pre.2) · [C 头文件](include/route.h) · [ABI 说明](docs/abi.md) · [接入 Reign](https://github.com/R-Open-Source/Reign)

Route 为客户端与自托管服务提供加密连接，支持单次调用、流式传输、双向通信和身份续期。本仓库提供 C 接口、异步 Rust 绑定、测试、示例和已签名的运行库清单。协议实现保留在私有仓库，使用 SDK 无需该仓库的访问权限。

Route SDK exposes a versioned C ABI and asynchronous Rust bindings for a prebuilt, private transport runtime. Build without access to the implementation repository. This preview is intended for integration testing.

## 在 Rust 应用中使用

```toml
[dependencies]
route = { package = "route-sdk", git = "https://github.com/R-Open-Source/Route-SDK.git", tag = "v1.0.0-pre.2" }
```

在应用中提交 `Cargo.lock`，随后运行 `cargo build --locked`。首次构建会按 Cargo 的 `TARGET` 自动取得一个静态库。无需安装独立运行服务，也不要求应用使用与静态库相同的 Rust 编译器。Rust 绑定使用 2024 edition，构建机需要 C 工具链。

使用 [Reign 的客户端或服务端 SDK](https://github.com/R-Open-Source/Reign/blob/main/docs/services.md) 时，直接引用 `reign_client::route` 或 `reign_service::route`。它们已固定配套版本。同一应用只链接一份运行库。

## 在 C 或 C++ 应用中使用

从本仓库检出对应版本。安装 Python 3 和支持 Ed25519 的 OpenSSL 3 或更新版本。可以用 `OPENSSL` 指定可执行文件。下载脚本与 Rust 绑定使用同一份签名清单。以下示例在 Linux x86-64 上执行，不需要 Rust。

```sh
target=x86_64-unknown-linux-gnu
python3 scripts/fetch.py "$target"
cc -std=c11 -Iinclude tests/abi.c "dist/$target/libroute.a" -lpthread -ldl -lm -o dist/check
./dist/check
```

macOS 将 `target` 改为 `aarch64-apple-darwin` 或 `x86_64-apple-darwin`。Windows 使用 MSVC 的 `route.lib`，系统链接依赖见 [ABI 说明](docs/abi.md)。C 与 C++ 均可直接包含 `route.h`。静态库由本机目标代码组成，调用方无需加载 Rust 动态库。

### 在本机验证 C 与 Rust 互通

下面的示例需要 Rust。服务端在回环地址上监听随机端口，只接受一次连接。客户端通过管道取得本次生成的测试证书和地址。正式应用应从可信渠道配置证书和用户凭据。

```sh
target=$(rustc -vV | sed -n 's/^host: //p')
python3 scripts/fetch.py "$target"
cc -std=c11 -Iinclude examples/echo.c "dist/$target/libroute.a" -lpthread -ldl -lm -o dist/echo
cargo run --locked --example echo | ./dist/echo
cargo test --locked
```

输出 `C -> Route -> Rust echo OK` 表示客户端完成了证书验证、认证和一次二进制回显。[客户端](examples/echo.c)只有一个未完成的请求。并发或宿主程序需要按事件类型和请求编号分发结果。

## 可下载的目标

| 平台 | 目标三元组 |
| --- | --- |
| Linux · glibc | `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu` |
| Linux · musl | `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl` |
| macOS | `aarch64-apple-darwin`、`x86_64-apple-darwin` |
| Windows · MSVC | `x86_64-pc-windows-msvc` |
| iOS 设备 | `aarch64-apple-ios` |
| iOS 模拟器 | `aarch64-apple-ios-sim`、`x86_64-apple-ios` |
| Android · API 24+ | `aarch64-linux-android`、`x86_64-linux-android` |

每个 `route-<target>.gz` 只包含一个压缩的 `libroute.a` 或 `route.lib`。不同操作系统、C 运行库或设备类型之间不能混用。目标列表表示有对应构建产物，设备运行情况见本次预发布说明。

## 校验与离线构建

构建脚本先用仓库中的 [Ed25519 公钥](release/ed25519.pub)验证[清单](release/manifest.json)的[签名](release/manifest.sig)，再核对 SDK 版本和 ABI。压缩文件和解压后的库分别检查字节数与 SHA-256。请从可信提交取得公钥和脚本。只改下载文件、版本或清单都不能通过检查。

| 选项 | 用法 |
| --- | --- |
| `ROUTE_SDK_DIR` | 存放原始 `route-<target>.gz` 的目录。显式指定后只读此处，文件缺失或被改动就报错 |
| `ROUTE_SDK_CACHE` | 指定 Rust 下载缓存，默认在 `$CARGO_HOME/route-sdk` 下按版本和哈希分目录 |
| `ROUTE_SDK_OFFLINE=1` | 禁用 Rust 构建脚本联网。Cargo 依赖另外使用 `cargo fetch --locked` 预取 |
| `--offline-dir <目录>` | 供 `scripts/fetch.py` 从本地加载原始压缩包，校验与在线模式相同 |

如需批量核验本次预发布的全部静态库，请将所有原始压缩包放在同一目录，运行 `python3 -B tests/artifacts.py /path/to/assets`。该测试也会检查缺包、截断、错误签名以及篡改后的文件。

构建工具先使用 GitHub 预发布直链。连接失败或下载中断时会尝试 GitHub 官方 API，再重试直链。两条路径都使用固定的签名清单，完整文件的哈希不匹配时立即停止。

HTTPS 仅用于获取公开构建依赖。应用连接服务端使用 Route/1，支持 QUIC 和 TCP + TLS 1.3。业务身份、证书分发及端到端内容保护由应用按场景配置。

## 许可

公开的头文件、Rust 绑定、脚本和示例采用 [GNU AGPLv3](LICENSE)（`AGPL-3.0-only`），附 [Route 链接许可](ROUTE-EXCEPTION)。预编译运行库适用[二进制许可](BINARY-LICENSE)。[第三方声明](THIRD-PARTY-NOTICES)列出各组件的独立许可。

分发时请附上运行库版本、获取地址、许可和第三方声明。提供公开代码的对应源码，包括对绑定的修改和构建脚本。其他项目适用的链接许可由各自的权利人决定。
