# CTZIP Lens 端到端资源基线

基线实现：`ae6ff97`（Lens 结果预算改动）。环境：Go 1.27.5、Windows amd64、AMD Ryzen 9 5900X。每个样本运行三次，不包含构建、合成语料生成或打包时间。原始记录见 [resource-baseline-windows.json](resource-baseline-windows.json)。

| 样本 | 文件数 | 输入字节 | 耗时中位数 | 峰值工作集读数中位数 |
|---|---:|---:|---:|---:|
| 小文件 | 2048 | 524288 | 177.64 ms | 83.5 MiB |
| 大文件 | 2 | 16777216 | 358.36 ms | 139.1 MiB |
| 长行高命中 | 1 | 17825792 | 352.82 ms | 136.8 MiB |

进程工作集取 Windows 子进程的峰值工作集读数，运行期间每约 10 ms 采样一次。最后一次采样可能早于进程退出。数据包含 Go 运行时、解码与输出编码成本。16 MiB 结果预算按保留项记账，不能视为进程内存上限。当前基线没有分阶段计时或 Go 堆采样，也没有用于判断优化比例的旧版对照。样本使用高重复文本，数据不能代表所有归档类型。

在 `argoseal` 目录用 Go 构建，在 PowerShell 7 中运行脚本。为每次运行选择一个尚不存在的输出目录。

```powershell
go build -mod=vendor -o ctzip-resource.exe ./cmd/ctzip
./cmd/ctzip/testdata/lensbench/run-resource-baseline.ps1 -CTZIP ./ctzip-resource.exe -WorkDir ./resource-run-01
```
