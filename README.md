# k-crypto-ed25519

K 语言的签名校验库。**实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

RFC 8032 Ed25519 纯签名验证，检查点编码、标量上界及公钥子群。实验实现，不支持 ctx、ph 或签名生成，未做独立密码审计。

## 使用

```k
import crypto_ed25519 from "kense-labs/k-crypto-ed25519@main";
```

[实际接口](crypto_ed25519.k) · [端到端调用示例](tests/e2e.k) · [有限域验证与反例](verification/README.md)

```sh
k run tests/e2e.k
k run verification/model.k
```

验证域为RFC 8032 空消息，分别变更签名 4 个位置、消息、公钥和长度。 [原始设计](DESIGN.md)、[接口提案](API.md)与[验收规划](ACCEPTANCE.md)用于追踪后续工作，未覆盖的能力不计为已实现。
