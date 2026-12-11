# HongTrace 2.4

Android / Linux（GKI 5.10 ARM64）上的 native 内存工具链。内核模块给权限，用户态做注入和钩子，PC 侧用 Python 下命令。

用在你自己控制的、有 root 的设备上。模块必须和这台机器的内核对上，换机型要重编，这不是配置问题，是硬约束。

## 能做什么

- 读别的进程的内存（单次 ≤ 1 MiB），写到进程里（改代码要显式开 `--code`），改完能撤销
- 列映射、列符号、在核内搜字节 pattern（默认 2 秒内必须返回）
- 把一个模块从内存里 dump 成 ELF，用 IDA 打开
- 抓设备网卡流量直写 pcap
- 在目标进程里挂内联钩子：读参数、改返回值、收命中（单次约 20 ns）
- 内核 kprobe/kretprobe、用户态软断点
- 五条隐身开关：节点、sysfs、lsmod 名字、TracerPid、maps 过滤

## 三条命令就能开始

```bash
# 1) 完全不需要设备：PC 侧自检
python3 prebuilt/pc/hongfrida.py --demo info

# 2) 有设备：推上去、加载、看能力位
adb shell 'mkdir -p /data/local/tmp/hong6'
adb push prebuilt/kernel-module/hongtrace-2.4-device-5.10.237-Fuutao-arm64.ko /data/local/tmp/hong6/hongtrace.ko
adb push prebuilt/android-arm64-v8a/. /data/local/tmp/hong6/
adb shell 'chmod 755 /data/local/tmp/hong6/*'
adb shell "su -c 'cd /data/local/tmp/hong6 && insmod ./hongtrace.ko && ./hongctl info'"

# 3) 挂一个钩子
python3 prebuilt/pc/hongfrida.py -U hook <PID> 'libtarget.so!some_func' --ret 1 --count 5
```

第 2 步的输出里出现 `abi=2.4 features=0x3fffdff` 才算加载对了。不是这个数，先看 [docs/04-注意事项.md](docs/04-注意事项.md) 的第一条。

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/README.md](docs/README.md) | 目录索引和最短流程 |
| [docs/01-编译.md](docs/01-编译.md) | 编用户态、编 Android 二进制、编内核模块（含 vermagic 变体） |
| [docs/02-部署与验收.md](docs/02-部署与验收.md) | 上机、验收三层、换机型、收工 |
| [docs/03-使用.md](docs/03-使用.md) | 逆向、脱壳、抓包、挂钩的具体命令 |
| [docs/04-注意事项.md](docs/04-注意事项.md) | 会踩的坑、硬边界、检测面、残留 |

## 目录

```
src/           全部源码与测试，make 在这里跑
sdk/include/   三个头文件就是 SDK（与 src/include 一致）
prebuilt/      已编译产物：内核模块、设备端二进制、PC 工具
```

每个子目录干什么，见 [docs/README.md](docs/README.md) 的最后一节。

## 许可

GPL-2.0 only（[LICENSE](LICENSE)）。`sdk/include/` 下三个头文件是用户态接口，带
`GPL-2.0 WITH Linux-syscall-note` 例外（[LICENSES/Linux-syscall-note.txt](LICENSES/Linux-syscall-note.txt)），
第三方工具 include 它们不会被传染。