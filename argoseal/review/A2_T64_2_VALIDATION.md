# A2 / T64-2（TEM-512）实现与验证报告

> 候选：T64-2 / TEM-512 **rev.1**（实验；suite 5 / transform 2）
> 验证范围：G0–G2 的自动化实现/统计子集，以及 G3 未完成项清单。
> 结论边界：**实现可逆、算术一致、统计与结构仅有初步观察；仍需 G3–G5。**
> 本报告不声称 T64-2“已验证安全”“门禁通过”或“比 T64-1 更强”，也不把任何统计阴性结果当成安全性证明。

## 1. 范围、文件与当前结论

本子任务只实现/修改以下文件（或 `review/t64lab/` 下的验证资产）：

| 路径 | 内容 |
|---|---|
| `t64_2.go` | 包内接口 `t64v2Cipher`、`newT64V2Cipher`、`forwardFrame`、`inverseFrame`、`clear`；C20、C20c、Λ_tensor、P_T、EM、HKDF 派生；末尾的实验验证钩子 `T64V2*` / `T64V2Lab` |
| `t64_2_test.go` | G0–G2 的 Go 单测、独立 Go 参考、KAT、边界/fuzz 种子、对称性探针、基准入口 |
| `cmd/t64lab/main.go` | 独立运行的 G0–G2 统计/结构/性能 harness（`-quick`、`-json`、可调样本数） |
| `docs/vectors-a2-t64.json` | rev.1 向量：schema、算法参数、RC、KAT、公共置换向量、固定点/对称性探针 |
| `review/t64lab/t64v2_ref.py` | 独立 Python 标准库参考实现，生成上述 JSON（手工 HKDF、嵌套列表 GF 张量、独立 C20） |
| `review/t64lab/*-rev1*.json/.txt`、`fuzz-rev1.txt` | 实际运行保存的 harness 输出、单测日志与 fuzz 日志 |

**当前可以说的**（仅此为止）：rev.1 的 Go 实现与独立 Python 参考在 C20/C20c/Λ_tensor/P_T/EM/KAT 上算术一致；正逆、帧长/尾部/输入不变等实现性质通过自动化检查；rev.1 的零输入实测不再固定（见 §6.3）；在指定样本上，所检查的 ChaCha 列旋转 λ 和 15 个 4×4 字网格平移中，P_T 均不交换（见 §6.4）。

**当前不能说的**：T64-2 安全、PRP/理想置换、门禁通过、比 T64-1 更强、后量子安全、无侧信道、无其他对称性/区分器。G3 尚未完成，G4/G5 外部评审/审计尚未进行。

## 2. 修订历史：rev.0 → rev.1（重要）

### 2.1 rev.0 的发现（已废弃，仅保留历史）

原候选为 `P_T(X)=C20(Λ_tensor(C20(X)))`。C20 是**不加常量、不加 key/counter、无 feed-forward** 的原始 20 轮 ChaCha 置换，因而 QuarterRound(0,0,0,0)=0，进而：

```
C20(0)=0       (原始 C20 的全零固定点)
Λ_tensor(0)=0  (GF(2)-线性)
P_T(0)=0       (rev.0)
```

这一点**不是**随机置换的偶发固定点，而是 rev.0 构造的结构性结果。独立 Python 参考与 Go 实现均在首次运行中观察到它；它也与红队 §3.5.4 中“0 通常不会一路固定”的预期相反。rev.0 的 EM-KAT 输出为 `92df5c8f...19da79a9`（完整旧值仅作历史记录，**不是 rev.1 的期望值**；不再保留为任何 rev.1 测试向量）。

### 2.2 rev.1 的变更（当前实现）

按 lead 给出的 **候选修订 rev.1**（SPEC 由 lead 同步更新；本子任务不改 SPEC）：

```
RC   = SHAKE256("ARGSEAL3/tensor64-v2/perm-const/v1" || 0x00, 128 bytes)
RC0  = RC[0:64], RC1 = RC[64:128]
C20c(X)    = C20(X xor RC0) xor RC1
C20c^{-1}(Y)= C20^{-1}(Y xor RC1) xor RC0
P_T(X)     = C20c(Λ_tensor(C20c(X)))
P_T^{-1}(Y)= C20c^{-1}(Λ_tensor^{-1}(C20c^{-1}(Y)))
```

其中标签末尾的 `0x00` 是 SHAKE256 输入的一部分；C20 内部仍是原始 20 轮公开置换。EM、K_in/K_out 派生、帧位置和接口不变；由于 H_full、标签、P 未变，**K_in/K_out 与 rev.0 相同**，但 P_T 与 T64-2 输出/KAT 改变。rev.1 的实测 `P_T(0)` 见 §6.3，**不为 0**。

rev.1 的公共常量（独立 Python `hashlib.shake_256` 与 Go 的 x/crypto SHAKE256 一致）：

```
RC0 = 9c48ee7bf84c0fdc102adeb835045152a0d26ebb6910ced948f77f320d04ca9ad4e4489ccde067ccef28789cec901d66268600a07438dcdbbd142723a67e9f4d
RC1 = 8d61a4dd7cb2355d1beb3a29b7f95a6464a9104e18663ba60265fb928fbac194869145fc2629b2a3daf6555cc1746c7adf4a47613cee4b8eaf9ba1255b93d32a
```

备注：这些常量是公开的、无秘密；它们只用于 C20c 的首尾 xor，不被当作 EM 白化密钥。

## 3. 算法实现要点（按 SPEC-A2 §3 第 6 步 / §5 与 rev.1）

- **派生**：`P=0005000200010001`；`K_in=HKDF-SHA-512(IKM=AK,salt=H_full,info=labelIn||P,64)`，`K_out` 用 `labelOut||P`；使用 `golang.org/x/crypto/hkdf` + `sha512.New` 读取 64 字节。`H_full` 是 32 字节 SHA-256。全零 AK/H 不被拒绝（有测试）；没有针对全零秘密的特殊分支。
- **C20**：16 个 uint32 little-endian 字；10 个 double-round（先列后斜线）；QR 固定 `rotl 16,12,8,7`；所有加法 mod 2^32；无秘密分支/秘密索引；C20 逆按 double-round 的反序（先逆斜线后逆列）逆操作。
- **C20c**：在 C20 外包装公开 RC0/RC1，逆按 `Y xor RC1 → C20^{-1} → xor RC0`。
- **Λ_tensor**：GF(2^8) mod `0x11B`，AES M / M^{-1}；flat 索引 `16*i+4*j+k`；mode 0、1、2 依次 MDS；`σ(n)=(5n+17) mod 64` 且 `Y[σ(n)]=X[n]`；逆为逆 σ 后 mode 2、1、0 的 M^{-1}。M/M^{-1} 系数表为**公开固定表**，索引是状态字节，不是秘密；核心分支/索引不依赖 AK/K_in/K_out。
- **P_T / EM / frame**：按 rev.1 串接；`Enc=P_T(X xor K_in) xor K_out`，`Dec=P_T^{-1}(Y xor K_out) xor K_in`；仅完整 64 B 块，尾 1..63 B 原样；`forwardFrame`/`inverseFrame` 返回新切片，不修改或别名输入。
- **验证钩子**（`t64_2.go` 末尾，明确标注非稳定 API、仅 G0–G3 验证用）：`T64V2C20/Inverse`、`T64V2C20c/Inverse`、`T64V2Lambda/Inverse`、`T64V2PublicPermutation/Inverse`、`T64V2Lab`（含 `Keys()`、`ForwardFrame`、`InverseFrame`、`Clear`）。A2 核心使用的包内接口签名未变。

## 4. rev.1 KAT（独立 Python 参考生成，Go 硬编码并复算）

固定输入：`AK=000102...1f`，`H_full=SHA-256(ASCII("ArgoSeal A2 T64-2 KAT header"))`，`P=0005000200010001`，`X=00..3f`。

```
AK hex       = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
H_full hex   = ad8f47f077b2fe3dd61a3205018bb4981aec57810c55affec2f5ca18a2495d7b
P hex        = 0005000200010001
input hex    = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
K_in hex     = 96d3084729de90d539573aa13cb86c5abe1f1ff20b7f1cafdd9faa4d8df98ff493130f2483d804b8a630cddc6139d1c4ea4b1c6eb473fd998b510c6b90aae456
K_out hex    = be4062d3508e7fb5a81527c076c5c8334ceca4a98d1f84ab59ce009441d1e44e584c90dcd52ab90c4913c0c16ba5ccadb6e315804ba432cb2e572445e43d5c45

C20c(X) hex            = 717d5cab7bda438d667ef5cf314864393573d897f5ca796282ca210bf29173ffb70600bbd21b462e170543a7d27852312be7c76426414d45f95112ac5cd41724
Λ(C20c(X)) hex         = 493ec38d59db9a56e5c5fe366c20bedac3e01b03ed89e639876e1c72f2c1010bdf79a73bc4dd160606ad26b7a6ae7977d3be9e8bf1a05f68b0e58ae1bcc55682
C20c(Λ(C20c(X))) hex   = 51d05962a5c3d638f3a9a8ace6daa8acba2b195c4c6575452ee0845b57a793715bddae133c410062be0ff630506a748da64d224fc3d142e53b8edf9624b68b17
output hex             = 6d057983023a2bd04a086942fedfff04ea4ae244da1a2758dc9ab4a7073cf0639f5767dbc52f3a6cdfcef3b2a62d6439d0477e0f65e0c351068b58acfd295a8d
decrypt(output) hex    = 000102...3f (与 input 相同)
```

`docs/vectors-a2-t64.json` 的 schema 为 `argoseal-a2-t64-vectors-v1`，`revision` 为 `"rev.1"`；包含 `algorithm`（参数、RC）、`kat`、`public_permutation_vectors`（zero/all_ff/ascending/a5 的 raw C20、C20c、Λ、P_T 及逆）、`fixed_point_probes`、`symmetry_probes`、`gf_basic_examples` 与 `revision_history`。`TestT64V2VectorsFile` 会解析该文件并逐项核对硬编码值，避免“测试和向量各自漂移”。

## 5. 独立验证与交叉核对

1. **Python 独立实现** `review/t64lab/t64v2_ref.py`：不使用 Go 代码或任何密码学库的 HKDF 实现；用 `hashlib`/`hmac` 手工 Extract/Expand；C20 用 Python 列表和 `int.from_bytes` 独立实现；Λ 用 `4×4×4` 嵌套列表和 bit-serial GF 乘法；C20c 用 hashlib 的 SHAKE256。它生成 `docs/vectors-a2-t64.json`，并与 Go 的 C20/C20c/Λ/P_T/EM/KAT 比较。  
2. **Go 内独立参考**：`TestT64V2C20IndependentReference` 用与生产实现不同的代码结构（局部变量 + 字面量 QR 元组）在 100 个随机状态上核对 raw C20 与其逆，并用参考 C20 外包 RC0/RC1 核对 C20c 与其逆。  
3. **RFC 8439 QR 基础向量**：`TestT64V2QuarterRoundRFC8439` 用 §2.1.1 的 `(0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567) → (0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb)` 核对 QR 和逆。  
4. **harness 独立派生**：`cmd/t64lab` 的 `runKAT` 独立实现 RFC 5869 HKDF-SHA-512（`crypto/hmac`）和 SHAKE256，核对 `T64V2Lab.Keys()` 与 `K_in/K_out`、`C20c(X)=C20(X xor RC0) xor RC1`。日志显示 `independent_kdf_match=true`、`independent_rc_and_c20c_wrapper_match=true`。  
5. 以上互证只支持**算术/实现一致性**；不构成安全性证明。

## 6. G0–G2 已做证据

### 6.1 G0：规格/代数自动化子集

- KAT（§4）通过，`TestT64V2KAT` 同时检查 RC0/RC1、HKDF 标签/参数、K_in/K_out、各中间值、P_T 正逆、EM 正逆和零输入。  
- C20/C20c、Λ、P_T 正逆与独立公共向量；`T64V2LambdaInverse(T64V2Lambda(x))`、`T64V2C20cInverse(T64V2C20c(x))` 等往返。  
- GF 基础：`0x57*0x83=0xc1`、`xtime(0x80)=0x1b`、公开乘表逐项一致、`M*M^{-1}=M^{-1}*M=I_4`（以 GF 乘法逐项计算）。  
- σ 双射（64 个像均不碰撞且全覆盖）、逆公式 `n=13*(m-17) mod 64`、`sigmaInv(sigma(x))=x`；Λ 在 40 个随机样本上核对 GF(2) 线性性与正逆。  
- C20 的 raw 零固定点被保留为历史结构事实并另行测试；rev.1 的 P_T(0) 不等于 0（§6.3）。  
- 局限：不是形式化定理证明，也没有对规格/实现的独立人类审查（G4）。

**实际命令/结果**：`go test -mod=mod -run '^(TestT64V2|FuzzT64V2)' -count=1 -v .` 退出 0；8 个顶层 T64 测试和 11 个 fuzz seed 子测试全部 PASS（日志 `review/t64lab/test-t64-rev1.txt`）。`go test -mod=mod -count=1 . ./cmd/t64lab` 退出 0；根包全套测试约 14.6 s 通过（日志 `review/t64lab/test-all-rev1.txt`）。

### 6.2 G1：实现自动化子集

- `TestT64V2FrameRoundTripAndBoundaries`：覆盖 0..200 的每个长度，以及 255/256/257、511/512/513、1023/1024/1025、4096/4097、1 MiB+63、1 MiB+64 等；检查 `forwardFrame`/`inverseFrame` 的双向往返、长度、边界、尾部原样、输入不被修改、返回值不与输入共享底层数组、块独立性、错误 AK/H 不解回、篡改后不解回、不同 AK/H 改变 K_in/K_out、全零 AK/H 可派生且往返成功、`clear` 清零且幂等。  
- `FuzzT64V2RoundTrip`：种子覆盖 0/1/63/64/65/127/128/129/255/256/257；普通 `go test` 中 11 个 seed 子测试通过。独立 fuzz 运行 15 s、4 workers，日志为 `fuzz: ... execs: 7068 ... PASS`；但**本机 Windows 上计数在约 3 s 后停在 0/sec**，实际有效执行有限，只能算“fuzz harness 可运行、未发现失败”，不能算充分 fuzz 覆盖。  
- 性能（lab full，单线程 `GOMAXPROCS=1`，Windows amd64，Go 1.27.5；机器 `AMD Ryzen 9 5900X 12-Core Processor`，12C/24T，最高 3701 MHz；无其他负载控制）：

| 测量（16 MiB，3 runs，单线程） | forward | inverse |
|---|---:|---:|
| 每 run 秒数 | 0.4062367, 0.4048935, 0.4039606 | 0.3803443, 0.3766467, 0.3775239 |
| 中位数吞吐 MB/s | **39.52** | **42.38** |
| 中位数 blocks/s（64 B） | **647,439** | **694,377** |

  这些数值包含每次调用的结果分配和整帧拷贝；与具体 CPU、Go 版本、负载有关，不能直接与 T64-1 或树外实现比较。round-trip 校验 OK。  
- 代码意图：QR/轮循环/Λ 模式循环/EM xor 循环均为固定操作，无依赖秘密的分支或秘密索引；公开表以当前状态字节为索引。**未**做形式化常量时间证明、编译器屏障/清零证明、缓存计时、故障注入/DFA 或外部实现审计。  
- 局限：没有独立 fuzzing 基础设施、没有全长度形式化测试、没有内存分配上限/生产路径组合验证（后者属于 A2 核心/集成与 G5）。

### 6.3 G2：固定点/零向量检查（rev.0 与 rev.1 对照）

在 4 个结构化输入（`00*64`、`ff*64`、`00..3f`、`a5*64`）上：

| 量 | rev.0（历史） | rev.1（当前） |
|---|---|---|
| `C20(0)` | `00*64`（固定） | `00*64`（raw C20 未变，仍固定） |
| `C20c(0)` | 不存在 | `2259ed31...369739`（非 0） |
| `Λ(C20c(0))` | 不适用 | `30b33afb...0d0b46`（非 0） |
| `P_T(0)` | `00*64`（固定） | `696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c`（**非 0**） |
| 4 个结构化输入中 `P_T(x)=x` 的数量 | 至少 zero | **0** |

`fixed_point_probes` 在 JSON 中保存 4 个输入的完整 P_T 输出。**这是 4 个样本的探针，不是穷举固定点搜索**；不能写“P_T 无固定点”。rev.0 的零固定点已被 rev.1 的公开常量包装消除（针对这一个输入实测），但仍有待 G3 检查其他结构。

### 6.4 G2：雪崩、输出 bit bias、已知 ChaCha 列旋转/对称性探针

**雪崩**（full，4096 样本；每个样本新随机 32 B AK、32 B H_full、64 B 明文，并翻转一个均匀随机的输入 bit；输出 bit 翻转数为 512-bit 异或的汉明重量）：

```
samples=4096, mean=256.1279, population stddev=11.2164, min=214, max=300
independent-bit reference: mean=256, stddev=sqrt(128)=11.3137
```

完整 0..512 直方图在 `review/t64lab/lab-results-rev1-full.json` 的 `avalanche.histogram_bit_flips_0_to_512`。均值/离散度与“每位约半翻转”的粗略预期相容；有限样本、固定 seed、单模型，不构成雪崩定理或区分器结论。

**输出 bit bias**（full，8192 样本；每样本新随机 AK/H_full 和随机 64 B 明文，统计所有输出位）：

```
samples=8192 (each bit 8192 blocks)
overall one probability = 0.49999475479125977
per-bit probability range = [0.48388671875, 0.518798828125]
max |p-1/2| = 0.018798828125 at bit index 257
Pearson chi-square = 543.5634765625, df=511
unbiased reference: mean 511, std sqrt(2*511)=31.9687
```

（JSON 也保存 512 个 `bit_one_counts`。）未计算 p 值；同一块内 512 位不独立，且这是一个固定 seed/固定实验设计。观察值为 543.56，对比 df=511 的参考均值 511 / 标准差约 32；不能仅据此判断“无偏差”，也不能推导安全余量。

**已知列旋转 λ（具体定义）**：ChaCha 状态按 4×4 个 32-bit 字排列（字索引 `4*r+c`，little-endian）。本报告中的 λ 是**把每一行的四个 128-bit 列整体循环移位两位**：`output(r,c)=input(r,(c+2) mod 4)`，即列 0↔2、列 1↔3（`dr=0, dc=2`）。在这一定义下，raw C20 的交换性得到数值确认，符合红队引用的 ChaCha 列旋转不变性族。注意：**不是**把某个 128-bit 列内部的四个 32-bit 字旋转两位；后者在这组测试中不与 raw C20 交换，不是本报告使用的已知 λ。

在 `x=00..3f` 样本上（完整 hex 在 JSON `symmetry_probes.known_column_rotation`）：

| 函数 | 是否与 λ 交换 |
|---|---|
| raw `C20` | **是**（`C20(λx)=λ(C20x)`） |
| `C20c` | **否**（rev.1 公开常量包装后，样本上不等） |
| `Λ_tensor` | **否** |
| rev.1 `P_T` | **否** |

具体地，`P_T(λ(x)) = 9a277791...9469f04a19` 与 `λ(P_T(x)) = f3a9a8ac...3d142e5` 不相等（完整值见 JSON）。此外，在 15 个非恒等 4×4 字网格平移上的完整小家族探针（`dr,dc∈Z4`，字索引 `4r+c`）得到：

```
raw C20 可交换的平移 = [(0,1), (0,2), (0,3)]      (三个列移位)
C20c    可交换的平移 = []                         (无)
Λ       可交换的平移 = [(1,0), (2,0), (3,0)]      (三个行移位)
P_T     可交换的平移 = []                         (无)
```

（均为 `x=00..3f` 的有限样本探针；raw C20 的列移位交换性还在 16 个随机样本上复测，P_T 在随机样本上均未与 λ 交换。）

**解释边界**：

- 这些结果只说明**该特定 λ 及该 15 个平移**在所用样本上不构成 rev.1 P_T 的严格交换对称；不能推出“所有低秩交换子/仿射不变子空间/旋转偏差都消失”，也不能推出“没有优于通用界的区分器”。完整搜索未做（§7）。
- 红队 §3.5.1 提到的裸 EM–ChaCha 约 **2^128 查询级区分**是文献结果；**本子任务没有实现或复现该攻击**，也没有证明它在 rev.1 上失效或仍有效。raw C20 仍与上述列移位交换，这是设计已知结构；rev.1 的 C20c 与 P_T 在样本上打破它，但这是否足以排除所有相关区分器仍需 G3。
- `Λ_tensor` 本身是可逆 GF(2)-线性的，固定 0；其固定点不等同于 P_T 固定点。rev.1 的 P_T(0) 实测非 0（§6.3）。

## 7. G3 状态：未完成（不得读成通过）

**G3 自动化做了的部分**：没有实质性的 G3 密码分析自动化。只做了 §6.4 的已知列旋转/15 个平移的交换性探针和 §6.3 的固定点小样本探针；这些属于 G2 的初步结构/统计观察，不是差分、线性、积分、代数或不变子空间的工具化证明。

**明确未做**：

- 全轮/缩轮差分、线性 trail 的 MILP / SAT / SMT 搜索（含 ARX-aware 模型、活跃 S-box/字界、差分/线性概率界）；
- 代数次数、division property、积分/零和、不可能差分、boomerang/rectangle、截断差分；
- 完整的不变子空间/仿射子空间/低秩交换子/线性对称性搜索（超出上述具名 λ 与 15 个平移）；
- 有明确查询/时间优势的差分/线性/旋转统计区分器、密钥恢复、MITM、滑动、相关密钥分析；
- 对两密钥 EM 在“K_in/K_out 由同一 256-bit AK 经 HKDF 派生、非信息论独立”情形下的精确查询模型/界证明、RKA 与量子/QROM 分析；
- 独立人类密码分析、与 Mennink–Neves EM–ChaCha 区分器在同参数下的完整对照、外部实现审计；
- 完整侧信道/故障注入评估（缓存计时、DFA 等）；
- G4 公开专家评审、G5 外部审计与 AEAD 组合证明。

**因此 G3 未完成；G0–G2 门也不因本报告而“通过”。** 后续必须由独立评审者复核并攻击，不能把“没看到异常”当成安全结论。

## 8. 复现命令与产物

在 `argoseal` 根目录、Go 1.27.5 与约定的 `_gopath-a2`/`_gomodcache-a2`/`_gocache-a2` 环境下实际运行（本次因 vendor 状态使用 `-mod=mod`；未修改 go.mod/vendor）：

```text
go test -mod=mod -run '^(TestT64V2|FuzzT64V2)' -count=1 -v .
go test -mod=mod -count=1 . ./cmd/t64lab
go test -mod=mod -run '^$' -fuzz '^FuzzT64V2RoundTrip$' -fuzztime 20s .
python review/t64lab/t64v2_ref.py --out docs/vectors-a2-t64.json
go run -mod=mod ./cmd/t64lab -quick -json
go run -mod=mod ./cmd/t64lab -json
```

harness 默认 full：`avalanche=4096`、`bias=8192`、`roundtrip=2048`、`bench=16 MiB × 3`、seed `0x74322026`（1949442086）；`-quick`：256/512/128/2 MiB×2。`-json` 输出单个 JSON 文档。`cmd/t64lab` 的输出本身也列出 `g3_not_completed` 并带 `DISCLAIMER`。

保存的本次输出：

- `review/t64lab/lab-results-rev1-full.json` / `.txt`（full，生成时间 2026-12-25T10:16:33Z）；  
- `review/t64lab/lab-results-rev1-quick.json` / `.txt`（quick，2026-12-25T10:16:37Z）；  
- `review/t64lab/test-t64-rev1.txt`、`test-all-rev1.txt`（测试日志）；  
- `review/t64lab/fuzz-rev1.txt`（15 s / 4 workers fuzz 日志；有效执行有限，见 §6.2）；  
- `docs/vectors-a2-t64.json`（rev.1 向量，独立 Python 生成）。

## 9. 结论

rev.1 的 T64-2/TEM-512 **实现可逆、与独立参考算术一致；雪崩、输出 bit bias、固定点及指定平移对称性仅有初步统计/结构观察**。rev.1 已针对 rev.0 的 `P_T(0)=0` 作出公开常量修订并实测消除了该零固定点，但没有证明其他结构或区分器不存在。**仍需完成 G3 密码分析、G4 公开专家评审与 G5 组合/工程/外部审计**；在此之前 T64-2 只能保持 `EXPERIMENTAL`，不能进入默认或作任何安全/强度比较声明。
