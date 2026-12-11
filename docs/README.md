# 文档

## 我该看哪份

| 你想干的事 | 看 |
| --- | --- |
| 把它装上、确认能跑 | 本页下面那段，然后 [02-部署与验收](02-部署与验收.md) |
| 自己编一遍 | [01-编译](01-编译.md) |
| 实际做逆向 / 脱壳 / 抓包 / 挂钩 | [03-使用](03-使用.md) |
| 报错了、加载不上、钩子不生效 | [04-注意事项](04-注意事项.md) |

## 最短流程

前提：一台 root 过的 Android 设备（arm64），一个和它内核 vermagic 对得上的 `hongtrace.ko`。

```bash
adb shell 'mkdir -p /data/local/tmp/hong6'
adb push prebuilt/kernel-module/hongtrace-2.4-device-5.10.237-Fuutao-arm64.ko /data/local/tmp/hong6/hongtrace.ko
adb push prebuilt/android-arm64-v8a/. /data/local/tmp/hong6/
adb push src/tools/device_abi24_test.sh src/tools/ondevice/*.sh /data/local/tmp/hong6/
adb shell 'chmod 755 /data/local/tmp/hong6/*'

adb shell "su -c 'cd /data/local/tmp/hong6 && insmod ./hongtrace.ko && ./hongctl info'"
#   abi=2.4 features=0x3fffdff ...   ← 这行对了再往下

adb shell "su -c 'cd /data/local/tmp/hong6 && ./opt6_device_test'"     # 26 项验收
python3 prebuilt/pc/hongfrida.py -U ps                                  # PC 侧能连上

adb shell "su -c 'cd /data/local/tmp/hong6 && sh cleanup.sh'"          # 收工，务必跑
```

## 目录里各是什么

```
src/                 源码与测试，构建根（make 在这里跑）
├── driver/          内核模块：会话、跨进程读写、扫描、软断点、kprobe、事件环、隐身
├── include/         UAPI 与 C SDK（三个头文件，带布局静态断言）
├── core/            环消费状态机，mmap / read 双模式
├── rt/              AArch64 指令重定位、内联钩子桩的规划
├── l3_rt/           注入进目标进程里的 dispatcher
├── l4_inject/       注入器：seize 线程、远程 dlopen、打补丁、回读、还原
├── agent/           设备端 Agent（行协议、ELF 符号、ptrace、抓包）
├── cli/             hongctl
├── host/            PC 侧离线解析：NDJSON 汇总、pcap、协议描述
├── tools/           构建与验收脚本；ondevice/ 是单次会话用的短脚本，remote/ 是构建机脚本
├── tests/           单测、设备验收程序
└── examples/        规则、协议描述、样例数据

sdk/include/         上面那三个头文件的副本，只接接口的话拿这个
prebuilt/            已编译产物
├── kernel-module/   三个 .ko（1 个真机验过、2 个 reference 变体）+ 参考符号表
├── android-arm64-v8a/ 设备端：hongctl、hong-agent、hong-inject、libhongrt.so、验收程序
└── pc/              PC 侧 Python 工具（和 src/ 里逐字节一致）
```

`prebuilt/` 里的东西不用编译就能用；`src/` 才是要编的。两者内容相同（PC 工具和 SDK 头是副本），
用 `python3 src/tools/verify_layout.py` 可以确认没有漂。