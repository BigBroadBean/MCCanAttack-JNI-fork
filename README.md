# Phantom — Minecraft 注入式菜单工具 (ESP + 能否攻击检测) (C++ JNI DLL 注入)

> 幻影工作室 (Phantom Studio) 出品

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

通过向运行中的 Minecraft (java/javaw 进程) 注入 DLL，每 5ms 读取
`Minecraft` 单例的 `thePlayer` / `objectMouseOver`，判断玩家当前
**是否瞄准到了一个可以攻击的生物**，并通过 UDP 向本机 35785 端口
持续上报 1 字节 (0x31='1'=可以攻击 / 0x30='0'=不可以)，同时把结果
写入共享内存供外部程序读取。

**注入式菜单工具**：按 **右 Shift** 唤出可折叠覆盖菜单（鼠标操作），
内置 **AC 自动连点**（左右键独立 CPS 最高 35，滑块+手动输入，仅攻击可攻击目标/
仅方块模式）和 **ESP**（3D/2D 方框 + 名字/血量标签，默认关闭），
聚焦 **1.8.9 及 Forge 版本**（其余版本核心检测照旧、ESP 自动停用）。

## 支持的版本 / 客户端

| 标识 | 适用环境 | 命名体系 | 验证方式 |
|---|---|---|---|
| `mcp189` | MCP 反混淆客户端 1.8.9 | MCP 名 | 假客户端测试 ✅ |
| `vanilla189` | 原版启动器 1.8.9 | 混淆名 (ave/A/h/s) | 假客户端测试 ✅ + 官方 jar 反编译核对 |
| `forge189` | Forge 1.8.9（类名混淆+成员SRG，少见形态） | 混淆类名 + SRG 成员 | 假客户端测试 ✅ |
| `forge189mcp` | **Forge 1.8.9 标准运行时** | **MCP 类名 + SRG 成员** | **真机实测 ✅ (PCL+OptiFine)** |
| `forge1122` | **Forge 1.12.2** | **MCP 类名 + SRG 成员**（RayTraceResult 改名） | **真机实测 ✅** |
| `vanilla1201` | 原版 / Fabric 1.20.1 | 官方混淆名 | 假客户端测试 ✅ + Mojang 官方映射核对 |
| `forge1201obf` | Forge/NeoForge 1.20.1（理论形态） | Mojang 类名 + 混淆成员 | 假客户端测试 ✅ |
| `forge1201stb` | **Forge/NeoForge 1.20.1 标准运行时** | **Mojang 类名 + MCP stable 成员** | **真机实测 ✅** |
| `forge1201` | Forge/NeoForge 1.20.1（其他形态） | Mojang 官方名 | 假客户端测试 ✅ + Mojang 官方映射核对 |

DLL 按上表顺序自动尝试 8 套命名，**无需任何配置**。注入后 `map=` 字段显示命中的体系。

> **重要发现（真机实测）**：
> - **Forge 1.8.9**：FML 运行时反混淆 = **类名转 MCP 名**（`net.minecraft.client.Minecraft`）+ **成员转 SRG 名**（`func_71410_x`）
> - **Forge 1.20.1**：ModLauncher = **类名用 Mojang 官方名**（`net.minecraft.client.Minecraft`）+ **成员用 MCP stable 名**（`m_91087_` 格式）
> 两个版本都既不是纯混淆也不是纯官方名——这就是本项目踩坑最多的部分（详见《技术文档》复盘）。

## 判定逻辑

```
canAttack = (objectMouseOver != null)
         && (typeOfHit == ENTITY)              // 准星命中实体
         && (目标 instanceof EntityLivingBase)  // 目标是活物
         && (目标.isEntityAlive())             // 目标存活
         && (目标 != 玩家自己)
         && (canAttackWithItem() || 版本无此检查)  // 1.8.9: 手持物品能造成伤害
         && (isAttackable()  || 版本无此检查)      // 1.20.1: 目标可被攻击
```

## 文件结构

```
Phantom/
├── build.bat                 一键编译 (需要 MinGW-w64 g++)
├── Phantom.dll               注入到游戏进程的 JNI 工具 DLL (检测 + UDP 上报 + 菜单/ESP)
├── PhantomInjector.exe       注入器 (注入即退出, 无显示)
├── include/                  JNI/JVMTI 头文件
├── src/
│   ├── MCCanAttackJni.cpp    注入 DLL 源码 (9 套映射表 + 环境探测 + UDP 上报 + 菜单/ESP)
│   └── injector.cpp          注入器源码
├── test/                     假客户端测试 (5 种命名体系各一套)
├── verify/                   验证工具 (jmap/jcmd 记录等)
├── JNI零基础教学.md           零基础入门教程
├── 技术文档.md                总思路 + 架构原理 + 调试历程 + Forge 规律
└── 避坑指南.md                JNI/注入开发避坑清单
```

## 使用方法

1. 启动游戏（上述任一环境），进入世界。
2. 运行 `PhantomInjector.exe`（与 DLL 同一目录），注入即退出：
   ```
   PhantomInjector.exe                       自动查找 Minecraft 窗口并注入
   PhantomInjector.exe -pid <PID>            手动指定进程
   PhantomInjector.exe -dll <路径>           指定 DLL 文件 (绕过同名缓存)
   PhantomInjector.exe -title <子串>         按窗口标题查找 (默认 "Minecraft")
   ```
3. DLL 注入后每 5ms 检测一次，并向本机 **35785 端口 (UDP)** 持续发送
   1 字节：`0x31` ('1') = 当前可以攻击准星所指的生物，`0x30` ('0') = 不可以。
   接收方无需应答，直接收 UDP 包即可。

### 注入式菜单（1.8.9 / Forge 1.8.9）

| 按键 | 功能 |
|---|---|
| **右 Shift** | 唤出/关闭菜单 |
| **Esc** | 关闭菜单 / 取消 CPS 输入 |
| **鼠标左键** | 点击菜单项 / 拖滑块 |

菜单为**可折叠分区树**，点击分区标题（`[-]`/`[+]`）折叠/展开：

```
▸ [-] COMBAT                      战斗区
│    [-] AUTO CLICK               AC 子分区
│    │    [-] LMB                 左键子分区
│    │    │   [✓] LMB Enabled     左键连点开关
│    │    │   [✓] Only Attackable 仅准星对准可攻击生物时才连点
│    │    │   LMB CPS  ═══● 8.0   左键速率滑块 (0.5-35, 一位小数)
│    │    [-] RMB                 右键子分区
│    │        [✓] RMB Enabled     右键连点开关
│    │        RMB Mode  ALL/BLOCK 右键模式
│    │        RMB CPS  ══● 8.0    右键速率滑块 (0.5-35, 一位小数)
▸ [-] RENDER                      渲染区
│    [-] ESP Options              ESP 子分区
│        [✓] ESP                  ESP 总开关 (默认关闭)
│        [✓] Show Name / Show Health / Players Only
│        Range  ═══● 64           绘制范围滑块
```

**AC 自动连点**：
- **LMB**：按住左键按 CPS 速率自动攻击；`Only Attackable` 开启时仅准星对准可攻击生物才连点
- **RMB**：`RMB Mode` 切换 **ALL**（全部连点）/ **BLOCK**（仅手持方块时连点，自动放置）
  - BLOCK 模式手持非方块时**完全不干预游戏** → 吃食物/拉弓等长按功能正常
- **CPS**：左右独立，**0.5~35，支持一位小数**（如 12.5）；滑块可**按住拖动**，点数值可**键盘输入**（数字/小数点/退格/回车确认）
- 连点用游戏自身 `clickMouse()/rightClickMouse()` 触发，右键连点自动重置放置节流

**ESP**（默认关闭，需手动开启）：
- 3D 立体框 / 2D 方框 + 实体名字/血量标签，范围/仅玩家过滤
- 投影用玩家坐标+朝向+FOV 重建相机矩阵（不依赖游戏渲染矩阵，与渲染状态隔离）
- 文字用 **GDI 位图 → GL 纹理**（Microsoft YaHei 抗锯齿+阴影，中英文皆可，不受游戏 shader 状态影响）

> 全部成员名/类名来自 MCP 1.8.9 官方映射（fields.csv / methods.csv / joined.srg），
> 4 套命名体系（MCP/混淆/SRG/混淆+SRG）自动适配，无需配置。

> 旧版的实时状态显示与 probe.log 诊断日志已移除；需要调试信息时可通过
> 共享内存 `Local\PhantomStatus_<pid>` 读取（字段含义见下文）。

## 导出函数 (供其他程序调用)

| 函数 | 说明 |
|---|---|
| `BOOL CanAttackNow()` | 直接返回当前是否能攻击 |
| `BOOL IsJniReady()` | JNI 是否已就绪 |
| `BOOL GetCanAttackStatus(CanAttackStatus*)` | 拷贝完整状态结构（含 map/env 字段） |

其他程序可通过共享内存 `Local\PhantomStatus_<pid>` (结构见
`MCCanAttackJni.cpp` 顶部) 读取状态，无需调用 DLL 函数。
ESP 数据链路状态在 `Local\PhantomEsp_<pid>` (espReady/entityCount/
首实体名/坐标/errMsg，结构见 `MCCanAttackJni.cpp` 的 `EspStatus`)。

## 测试方法（不需要开真实游戏）

`test/` 下有 5 套假客户端，分别模拟 5 种运行时的类名/成员名结构。
以 forge1201 为例：

```bat
cd test\forge1201
javac -encoding UTF-8 -d out TestMC1201F.java net\minecraft\client\Minecraft.java ^
      net\minecraft\client\player\LocalPlayer.java net\minecraft\world\entity\player\Player.java ^
      net\minecraft\world\entity\LivingEntity.java net\minecraft\world\entity\Entity.java ^
      net\minecraft\world\phys\HitResult.java net\minecraft\world\phys\EntityHitResult.java
java -cp out TestMC1201F        :: 另开终端运行下一条
PhantomInjector.exe             :: 注入后, 在本机 35785 端口收 UDP 0/1 即通过
                                :: (可用 python 监听: python -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',35785));print(s.recvfrom(64))" 循环执行)
```

**注意**：假客户端用 JDK 24 普通启动（单一类加载器），无法暴露
Forge/launchwrapper 的多加载器问题——**真机验证不可替代**（本项目的
核心 bug 全部是真机才暴露的）。

## 重新编译

```
build.bat
```

（需要 MinGW-w64 g++，路径可在 build.bat 中修改；JNI 头文件已内置在 include/）

## 原理说明

1. `PhantomInjector.exe` 找到 java/javaw 进程后，用
   `CreateRemoteThread + LoadLibraryA` 注入 `Phantom.dll`。
2. DLL 内工作线程通过 `JNI_GetCreatedJavaVMs` 拿到 JavaVM 并 `AttachCurrentThread`，
   找到游戏类加载器（`Launch.classLoader`，注意字段类型是 `LaunchClassLoader`！），
   用 JNI 反射解析 Minecraft 类/字段/方法 ID（9 套映射依次尝试）。
3. 每 5ms 计算一次 canAttack，通过 UDP 向本机 35785 端口发送 1 字节
   (0x31='1'=可以攻击 / 0x30='0'=不可以)，并写入共享内存
   `Local\PhantomStatus_<pid>`。
4. 任何程序监听 35785 端口即可获得实时状态（无需调用 DLL 函数）；
   也可读取共享内存获取完整状态（含 map/env 等诊断字段）。

> 完整原理、真机排查过程与踩坑记录见《技术文档.md》和《避坑指南.md》。
