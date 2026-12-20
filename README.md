# k-crypto-ed25519

K0325 · 签名校验 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

RFC 8032 Ed25519 纯签名验证，检查点编码、标量上界及公钥子群。实验实现，不支持 ctx、ph 或签名生成，未做独立密码审计。

## 架构与安装

公开接口与实现位于 [`crypto_ed25519.k`](crypto_ed25519.k)。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import crypto_ed25519;`：

```sh
k add kense-labs/k-crypto-ed25519 --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](crypto_ed25519.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：RFC 8032 空消息，分别变更签名 4 个位置、消息、公钥和长度。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
