//============================================================================
//  Phantom.dll (幻影工作室 Phantom Studio)
//  通过 JNI 注入到 Minecraft (java/javaw) 进程中的工具 DLL。
//
//  功能: 每 5ms 读取一次:
//      Minecraft.getMinecraft().thePlayer / player
//      Minecraft.getMinecraft().objectMouseOver / hitResult
//  判断玩家当前是否 "瞄准到了一个可以攻击的生物", 并把结果写入
//  共享内存 (Local\PhantomStatus_<pid>), 同时通过 UDP 向本机
//  35785 端口发送 1 字节 (0x31='1'=可以攻击 / 0x30='0'=不可以)。
//
//  注入式菜单 (右 Shift 唤出) + ESP (3D/2D 方框 + 名字/血量标签):
//  见文件尾部 "菜单 + ESP 渲染" 章节。
//
//  支持 5 套命名体系 (按顺序自动尝试):
//    1. mcp189      MCP 反混淆客户端 1.8.9 (MCP 名)
//    2. vanilla189  原版混淆客户端 1.8.9 (obfuscated 名)
//    3. forge189    Forge 1.8.9 运行时 (类=混淆名, 成员=SRG 名)
//    4. vanilla1201 原版/Fabric 1.20.1 运行时 (官方混淆名)
//    5. forge1201   Forge/NeoForge 1.20.1 运行时 (Mojang 官方名)
//
//  导出函数:
//    BOOL CanAttackNow(void)          -- 直接返回当前是否能攻击
//    BOOL IsJniReady(void)            -- JNI 是否已解析成功
//    BOOL GetCanAttackStatus(Status*) -- 拷贝完整状态结构
//============================================================================

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <jni.h>
#include <jvmti.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <stdarg.h>

//--------------------------------------------------------------------------
// 与 PhantomInjector.exe 共享的状态结构 (布局固定, 跨进程共享)
//--------------------------------------------------------------------------
#pragma pack(push, 1)
struct CanAttackStatus {
    DWORD        magic;            // 0x50484E54 = 'PHNT'
    DWORD        version;          // 3
    DWORD        pid;              // 被注入进程的 PID
    volatile LONG ready;           // JNI 解析是否成功
    volatile LONG inGame;          // 是否已进入游戏 (mc && player != null)
    volatile LONG canAttack;       // 核心结果: 当前是否能攻击
    volatile LONG hitType;         // 0=未命中 1=命中方块 2=命中实体
    volatile LONG targetLiving;    // 目标是否为 LivingEntity
    volatile LONG targetAlive;     // 目标是否存活
    volatile LONG targetIsPlayer;  // 目标是否是玩家自己
    char          targetName[128]; // 目标的类名 (如 EntityZombie / pr / bfj)
    char          mappingName[32]; // 命中的命名体系 (如 forge1201)
    char          envName[48];     // 环境探测结果 (forge/optifine/fabric/launchwrapper)
    char          loaderName[48];  // 使用的游戏类加载器类名
    char          errMsg[96];      // 最近一次错误详情 (类名/异常信息)
    char          failLog[160];    // 最近一轮 5 套映射的失败原因汇总
    volatile LONG mcNull;          // 1 = getMinecraft() 返回 null (双份类副本问题)
    volatile LONG tick;            // 更新计数
    volatile LONG lastError;       // 最近一次错误码, 0=无错误
};
//--------------------------------------------------------------------------
// ESP 状态共享结构 (供外部程序/假客户端测试读取 ESP 数据链路, 布局固定)
//--------------------------------------------------------------------------
#pragma pack(push, 1)
struct EspStatus {
    DWORD        magic;            // 0x50455350 = 'PESP'
    DWORD        version;          // 2
    DWORD        pid;
    volatile LONG espReady;        // ESP 映射解析是否成功
    volatile LONG espEnabled;      // 菜单里的 ESP 总开关
    volatile LONG hookInstalled;   // wglSwapBuffers hook 是否安装成功
    volatile LONG hookCalls;       // MySwapBuffers 被调用次数 (验证 hook 生效)
    volatile LONG entityCount;     // 最近一轮遍历读到的实体数
    volatile LONG livingCount;     // 其中 LivingBase 数量
    volatile LONG validCount;      // 存活且在范围内的数量
    char          firstEntityName[64];
    double        firstEntityX, firstEntityY, firstEntityZ; // 首个实体的坐标
    char          errMsg[128];     // ESP 解析失败原因
};
#pragma pack(pop)

static const char* kMapNameFmt = "Local\\PhantomStatus_%lu";
static const char* kEspMapNameFmt = "Local\\PhantomEsp_%lu";
static const DWORD kMagic      = 0x50484E54;   // 'PHNT'
static const DWORD kVersion    = 4;
static const DWORD kEspMagic   = 0x50455350;   // 'PESP'

static HANDLE           g_map    = NULL;
static CanAttackStatus* g_status = NULL;
static volatile LONG    g_stop   = 0;

static HANDLE           g_espMap    = NULL;
static EspStatus*       g_espStatus = NULL;

// UDP 上报: 向本机 35785 端口发送 0/1 (1=可以攻击, 0=不可以)
static SOCKET               g_sock = INVALID_SOCKET;
static struct sockaddr_in   g_dst;

struct EspResolved;                                     // 前向声明 (定义在 ESP 章节)
static void CopyName(char* dst, size_t cap, const char* src); // 前向声明
static void DiagLog(const char* fmt, ...);                    // 前向声明
static void RenderDiag(const char* fmt, ...);                 // 前向声明
static void FreezeMouseDelta(JNIEnv* env, const EspResolved& r); // 前向声明
static jclass FindLoadedGameClass(JNIEnv* env, jobject loader, const char* name,
                                  jclass clsCls, jmethodID forName,
                                  const char* getterName, const char* getterSig); // 前向声明

// 追加失败原因到 failLog (每轮解析开始前清空)
static void AppendFail(const char* s)
{
    if (!g_status || !s) return;
    size_t n = strlen(g_status->failLog);
    size_t m = strlen(s);
    if (n + m + 2 >= sizeof(g_status->failLog)) return;
    if (n > 0) g_status->failLog[n++] = ' ';
    memcpy(g_status->failLog + n, s, m + 1);
}

//--------------------------------------------------------------------------
// 一套命名体系下, 所有需要解析的东西叫什么。
// 字段方式: typeOfHitField / entityHitField 非空, 对应 GetFieldID
// 方法方式: typeOfHitGetter / entityHitGetter 非空, 对应 GetMethodID
// canAttackWithItem / isAttackable 为 NULL 表示该版本不存在此检查, 跳过。
// entityConstAlt: 枚举常量名的备用候选 (不同运行时可能不同)。
//--------------------------------------------------------------------------
struct JniMap {
    const char* name;              // 标识
    // Minecraft 主类
    const char* mcClass;
    const char* mcSig;             // getMinecraft 返回类型描述符
    const char* getMinecraft;
    // 玩家
    const char* thePlayerField;
    const char* playerFieldSig;
    // 准星结果
    const char* mopField;
    const char* mopFieldSig;
    const char* mopClass;
    // 命中类型 (字段或 getter)
    const char* typeOfHitField;
    const char* typeOfHitGetter;
    const char* typeOfHitSig;      // 字段描述符 或 getter 签名
    // 命中实体 (字段或 getter; getter 定义在 EntityHitResult 上)
    const char* entityHitClass;
    const char* entityHitField;
    const char* entityHitGetter;
    const char* entityHitSig;
    // 命中类型枚举
    const char* typeClass;
    const char* entityConstField;
    const char* entityConstAlt;
    const char* entityConstSig;
    // 实体通用
    const char* entityClass;
    const char* canAttackWithItem; // NULL = 跳过 (现代版本已移除)
    const char* isAliveMethod;
    const char* isAttackable;      // NULL = 跳过
    const char* livingClass;
};

// ---- 1. MCP 反混淆客户端 1.8.9 ----
static const JniMap kMcpMap = {
    "mcp189",
    "net/minecraft/client/Minecraft", "()Lnet/minecraft/client/Minecraft;", "getMinecraft",
    "thePlayer", "Lnet/minecraft/client/entity/EntityPlayerSP;",
    "objectMouseOver", "Lnet/minecraft/util/MovingObjectPosition;",
    "net/minecraft/util/MovingObjectPosition",
    "typeOfHit", NULL, "Lnet/minecraft/util/MovingObjectPosition$MovingObjectType;",
    NULL,
    "entityHit", NULL, "Lnet/minecraft/entity/Entity;",
    "net/minecraft/util/MovingObjectPosition$MovingObjectType",
    "ENTITY", NULL, "Lnet/minecraft/util/MovingObjectPosition$MovingObjectType;",
    "net/minecraft/entity/Entity",
    "canAttackWithItem", "isEntityAlive", NULL,
    "net/minecraft/entity/EntityLivingBase",
};

// ---- 2. 原版混淆客户端 1.8.9 ----
static const JniMap kVanilla189Map = {
    "vanilla189",
    "ave", "()Lave;", "A",
    "h", "Lbew;",
    "s", "Lauh;",
    "auh",
    "a", NULL, "Lauh$a;",
    NULL,
    "d", NULL, "Lpk;",
    "auh$a",
    "c", NULL, "Lauh$a;",
    "pk",
    "aD", "ai", NULL,
    "pr",
};

// ---- 3. Forge 1.8.9 (类=混淆名, 成员=SRG 名) ----
static const JniMap kForge189Map = {
    "forge189",
    "ave", "()Lave;", "func_71410_x",
    "field_71439_g", "Lbew;",
    "field_71476_x", "Lauh;",
    "auh",
    "field_72313_a", NULL, "Lauh$a;",
    NULL,
    "field_72308_g", NULL, "Lpk;",
    "auh$a",
    "ENTITY", "c", "Lauh$a;",
    "pk",
    "func_70075_an", "func_70089_S", NULL,
    "pr",
};

// ---- 3b. Forge 1.8.9 (FML 运行时反混淆: 类名=MCP 名, 成员=SRG 名) ----
// (实测验证: net.minecraft.client.Minecraft + func_71410_x)
static const JniMap kForge189McpMap = {
    "forge189mcp",
    "net/minecraft/client/Minecraft", "()Lnet/minecraft/client/Minecraft;", "func_71410_x",
    "field_71439_g", "Lnet/minecraft/client/entity/EntityPlayerSP;",
    "field_71476_x", "Lnet/minecraft/util/MovingObjectPosition;",
    "net/minecraft/util/MovingObjectPosition",
    "field_72313_a", NULL, "Lnet/minecraft/util/MovingObjectPosition$MovingObjectType;",
    NULL,
    "field_72308_g", NULL, "Lnet/minecraft/entity/Entity;",
    "net/minecraft/util/MovingObjectPosition$MovingObjectType",
    "ENTITY", "field_72376_c", "Lnet/minecraft/util/MovingObjectPosition$MovingObjectType;",
    "net/minecraft/entity/Entity",
    "func_70075_an", "func_70089_S", NULL,
    "net/minecraft/entity/EntityLivingBase",
};

// ---- 3c. Forge 1.12.2 (类名=MCP 名, 成员=SRG 名; 与 forge189mcp 同形态,
//       唯一区别: MovingObjectPosition 在 1.12 改名为 RayTraceResult!)
//  (真机实测: mccls:OK + 方法名 func_xxx; 映射来自 deobfuscation_data-1.12.2.lzma) ----
static const JniMap kForge1122Map = {
    "forge1122",
    "net/minecraft/client/Minecraft", "()Lnet/minecraft/client/Minecraft;", "func_71410_x",
    "field_71439_g", "Lnet/minecraft/client/entity/EntityPlayerSP;",
    "field_71476_x", "Lnet/minecraft/util/math/RayTraceResult;",
    "net/minecraft/util/math/RayTraceResult",
    "field_72313_a", NULL, "Lnet/minecraft/util/math/RayTraceResult$Type;",
    NULL,
    "field_72308_g", NULL, "Lnet/minecraft/entity/Entity;",
    "net/minecraft/util/math/RayTraceResult$Type",
    "ENTITY", "c", "Lnet/minecraft/util/math/RayTraceResult$Type;",
    "net/minecraft/entity/Entity",
    "func_70075_an", "func_70089_S", NULL,
    "net/minecraft/entity/EntityLivingBase",
};

// ---- 4. 原版/Fabric 1.20.1 (官方混淆名, 经 Mojang 官方映射验证) ----
static const JniMap kVanilla1201Map = {
    "vanilla1201",
    "enn", "()Lenn;", "N",
    "t", "Lfiy;",
    "w", "Leeg;",
    "eeg",
    NULL, "c", "()Leeg$a;",
    "eef",
    NULL, "a", "()Lbfj;",
    "eeg$a",
    "c", NULL, "Leeg$a;",
    "bfj",
    NULL, "bs", "cn",
    "bfz",
};

// ---- 4b. Forge/NeoForge 1.20.1 (类名=Mojang 官方名, 成员=混淆名) ----
// (真机实测: ModLauncher 只重映射类名, 成员名保持混淆!
//  混淆名来自 verify/client-1.20.1-mappings.txt 官方映射文件)
static const JniMap kForge1201ObfMap = {
    "forge1201obf",
    "net/minecraft/client/Minecraft", "()Lnet/minecraft/client/Minecraft;", "N",
    "t", "Lnet/minecraft/client/player/LocalPlayer;",
    "w", "Lnet/minecraft/world/phys/HitResult;",
    "net/minecraft/world/phys/HitResult",
    NULL, "c", "()Lnet/minecraft/world/phys/HitResult$Type;",
    "net/minecraft/world/phys/EntityHitResult",
    NULL, "a", "()Lnet/minecraft/world/entity/Entity;",
    "net/minecraft/world/phys/HitResult$Type",
    "c", NULL, "Lnet/minecraft/world/phys/HitResult$Type;",
    "net/minecraft/world/entity/Entity",
    NULL, "bs", "cn",
    "net/minecraft/world/entity/LivingEntity",
};

// ---- 4c. Forge/NeoForge 1.20.1 (类名=Mojang 官方名, 成员=MCP stable 名) ----
// (真机实测: 方法名是 m_91087_ 格式! 来自 mcp_config 的 stable 映射:
//  getInstance=m_91087_ player=f_91074_ hitResult=f_91077_ getType=m_6662_
//  getEntity=m_82443_ isAlive=m_6084_ isAttackable=m_6097_ ENTITY=ENTITY)
static const JniMap kForge1201StableMap = {
    "forge1201stb",
    "net/minecraft/client/Minecraft", "()Lnet/minecraft/client/Minecraft;", "m_91087_",
    "f_91074_", "Lnet/minecraft/client/player/LocalPlayer;",
    "f_91077_", "Lnet/minecraft/world/phys/HitResult;",
    "net/minecraft/world/phys/HitResult",
    NULL, "m_6662_", "()Lnet/minecraft/world/phys/HitResult$Type;",
    "net/minecraft/world/phys/EntityHitResult",
    NULL, "m_82443_", "()Lnet/minecraft/world/entity/Entity;",
    "net/minecraft/world/phys/HitResult$Type",
    "ENTITY", NULL, "Lnet/minecraft/world/phys/HitResult$Type;",
    "net/minecraft/world/entity/Entity",
    NULL, "m_6084_", "m_6097_",
    "net/minecraft/world/entity/LivingEntity",
};

// ---- 5. Forge/NeoForge 1.20.1 (Mojang 官方名) ----
static const JniMap kOfficial1201Map = {
    "forge1201",
    "net/minecraft/client/Minecraft", "()Lnet/minecraft/client/Minecraft;", "getInstance",
    "player", "Lnet/minecraft/client/player/LocalPlayer;",
    "hitResult", "Lnet/minecraft/world/phys/HitResult;",
    "net/minecraft/world/phys/HitResult",
    NULL, "getType", "()Lnet/minecraft/world/phys/HitResult$Type;",
    "net/minecraft/world/phys/EntityHitResult",
    NULL, "getEntity", "()Lnet/minecraft/world/entity/Entity;",
    "net/minecraft/world/phys/HitResult$Type",
    "ENTITY", NULL, "Lnet/minecraft/world/phys/HitResult$Type;",
    "net/minecraft/world/entity/Entity",
    NULL, "isAlive", "isAttackable",
    "net/minecraft/world/entity/LivingEntity",
};

static const JniMap* kAllMaps[] = {
    &kMcpMap, &kVanilla189Map, &kForge189Map, &kForge189McpMap, &kForge1122Map,
    &kVanilla1201Map, &kForge1201ObfMap, &kForge1201StableMap, &kOfficial1201Map,
};
static const int kMapCount = (int)(sizeof(kAllMaps) / sizeof(kAllMaps[0]));

//--------------------------------------------------------------------------
// ESP 映射: 与 kAllMaps 同下标关联。1.8.9 四套启用, 其余版本置 NULL 停用。
// theWorldSig / loadedEntityListSig 为 NULL 时走 Java 反射兜底 (无需签名)。
// 注意: 这些名字都来自 1.8.9 官方 mapping (joined.srg / fields.csv,
// 已通过 nobody-client 1.8.9 JNI 项目 + Sourcegraph 交叉验证)。
//--------------------------------------------------------------------------
struct EspMap {
    // 类名 (不同命名体系不同: MCP 名 / 混淆名; 用斜杠分隔)
    const char* worldClass;        // World 类
    const char* entityClass;       // Entity 类
    const char* livingClass;       // EntityLivingBase 类
    const char* playerClass;       // EntityPlayer 类
    const char* gameSettingsClass; // GameSettings 类
    // 字段
    const char* theWorld;          // Minecraft.theWorld 字段名 (SRG/MCP)
    const char* theWorldSig;       // 字段签名 (NULL=用反射)
    const char* loadedEntityList;  // World.loadedEntityList 字段名
    const char* loadedEntityListSig;
    const char* posX, *posY, *posZ;
    const char* width, *height;
    const char* isDead;
    const char* getName;
    const char* getHealth, *getMaxHealth;
    // 自建相机投影用 (wglSwapBuffers 时游戏已切到 GUI 正交矩阵, 3D 世界矩阵已丢失,
    // 需要从玩家坐标+朝向+FOV 重建相机):
    const char* rotationYaw;       // Entity.rotationYaw 字段
    const char* rotationPitch;     // Entity.rotationPitch 字段
    const char* eyeHeight;         // Entity.getEyeHeight 方法 ()F
    const char* gameSettings;      // Minecraft.gameSettings 字段
    const char* gameSettingsSig;
    const char* fovSetting;        // GameSettings.fovSetting 字段 (F)
    // 菜单暂停视角用: 菜单打开时清零 mouseHelper.deltaX/deltaY + 消耗 Mouse.getDX 累积
    const char* mouseHelperClass;  // net/minecraft/util/MouseHelper (或混淆 avf)
    const char* mouseHelper;       // Minecraft.mouseHelper 字段
    const char* deltaX;            // MouseHelper.deltaX (int)
    const char* deltaY;            // MouseHelper.deltaY (int)
    // 菜单/ESP 文字: 用游戏自带 FontRenderer (点阵字体在 OptiFine GL 状态下会乱码)
    const char* fontRendererClass; // net/minecraft/client/gui/FontRenderer (或混淆 avn)
    const char* fontRendererObj;   // Minecraft.fontRendererObj 字段
    const char* drawStringShadow;  // FontRenderer.drawStringWithShadow 方法
    const char* drawStringShadowSig;
    const char* getStringWidth;    // FontRenderer.getStringWidth 方法 (居中用)
    // 自动连点 (AC): 用游戏自身方法触发攻击/使用, 比模拟 setButtonState 可靠
    const char* clickMouse;        // Minecraft.clickMouse 方法 (左键攻击)
    const char* rightClickMouse;   // Minecraft.rightClickMouse 方法 (右键使用)
    const char* rightClickDelayTimer; // Minecraft.rightClickDelayTimer 字段 (右键节流, 重置为0)
    const char* keyBindingClass;   // net/minecraft/client/settings/KeyBinding (或混淆 avb)
    const char* keyBindAttack;     // GameSettings.keyBindAttack 字段
    const char* keyBindUseItem;    // GameSettings.keyBindUseItem 字段
    const char* pressed;           // KeyBinding.pressed 字段 (按住抑制, 让 CPS 主导)
    // AC 右键 Use/Place 模式: 手持物品识别 (类名/字段名/方法名随命名体系)
    const char* inventoryClass;    // InventoryPlayer 类
    const char* inventory;         // EntityPlayer.inventory 字段
    const char* getCurrentItem;    // InventoryPlayer.getCurrentItem 方法
    const char* itemStackClass;    // ItemStack 类
    const char* getItem;           // ItemStack.getItem 方法
};

// NULL 占位宏: 该版本不支持 ESP/AC (非 1.8.9)
#define ESP_NONE { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL }

// 四套 1.8.9 的 ESP 映射 (成员名来自 fields.csv/methods.csv, 类名/混淆名来自 joined.srg,
// 均为用户提供的 MCP 1.8.9 官方映射文件, 已全部交叉核对)
static const EspMap kEspMaps[] = {
    // 0. mcp189 (MCP 反混淆 1.8.9) —— 类=MCP, 成员=MCP
    { "net/minecraft/world/World", "net/minecraft/entity/Entity",
      "net/minecraft/entity/EntityLivingBase", "net/minecraft/entity/player/EntityPlayer",
      "net/minecraft/client/settings/GameSettings",
      "theWorld", "Lnet/minecraft/client/multiplayer/WorldClient;",
      "loadedEntityList", "Ljava/util/List;",
      "posX", "posY", "posZ", "width", "height", "isDead",
      "getName", "getHealth", "getMaxHealth",
      "rotationYaw", "rotationPitch", "getEyeHeight",
      "gameSettings", "Lnet/minecraft/client/settings/GameSettings;", "fovSetting",
      "net/minecraft/util/MouseHelper", "mouseHelper", "deltaX", "deltaY",
      "net/minecraft/client/gui/FontRenderer", "fontRendererObj",
      "drawStringWithShadow", "(Ljava/lang/String;FFI)I", "getStringWidth",
      "clickMouse", "rightClickMouse", "rightClickDelayTimer",
      "net/minecraft/client/settings/KeyBinding", "keyBindAttack", "keyBindUseItem", "pressed",
      "net/minecraft/entity/player/InventoryPlayer", "inventory", "getCurrentItem",
      "net/minecraft/item/ItemStack", "getItem" },
    // 1. vanilla189 (原版混淆 1.8.9) —— 类=混淆, 成员=混淆
    { "adm", "pk", "pr", "wn", "avh",
      "f", "Lbdb;", "f", "Ljava/util/List;",
      "s", "t", "u", "J", "K", "I",
      "e_", "bn", "bu",
      "y", "z", "aS",
      "t", "Lavh;", "aI",
      "avf", "B", "a", "b",
      "avn", "field_71466_p", "func_175063_a", "(Ljava/lang/String;FFI)I", "func_78256_a",
      "aw", "ax", "ap", "avb", "ai", "ag", "h",
      "wm", "bi", "h", "zx", "b" },
    // 2. forge189 (类=混淆, 成员=SRG)
    { "adm", "pk", "pr", "wn", "avh",
      "field_71441_e", "Lbdb;", "field_72996_f", "Ljava/util/List;",
      "field_70165_t", "field_70163_u", "field_70161_v",
      "field_70130_N", "field_70131_O", "field_70128_L",
      "func_70005_c_", "func_110143_aJ", "func_110138_aP",
      "field_70177_z", "field_70125_A", "func_70047_e",
      "field_71474_y", "Lavh;", "field_74334_X",
      "avf", "field_71417_B", "field_74377_a", "field_74375_b",
      "avn", "field_71466_p", "func_175063_a", "(Ljava/lang/String;FFI)I", "func_78256_a",
      "func_147116_af", "func_147121_ag", "field_71467_ac", "avb",
      "field_74312_F", "field_74313_G", "field_74513_e",
      "wm", "field_71071_by", "func_70448_g", "zx", "func_77973_b" },
    // 3. forge189mcp (Forge 1.8.9 标准运行时: 类=MCP, 成员=SRG) —— 真机形态
    { "net/minecraft/world/World", "net/minecraft/entity/Entity",
      "net/minecraft/entity/EntityLivingBase", "net/minecraft/entity/player/EntityPlayer",
      "net/minecraft/client/settings/GameSettings",
      "field_71441_e", "Lnet/minecraft/client/multiplayer/WorldClient;",
      "field_72996_f", "Ljava/util/List;",
      "field_70165_t", "field_70163_u", "field_70161_v",
      "field_70130_N", "field_70131_O", "field_70128_L",
      "func_70005_c_", "func_110143_aJ", "func_110138_aP",
      "field_70177_z", "field_70125_A", "func_70047_e",
      "field_71474_y", "Lnet/minecraft/client/settings/GameSettings;", "field_74334_X",
      "net/minecraft/util/MouseHelper", "field_71417_B", "field_74377_a", "field_74375_b",
      "net/minecraft/client/gui/FontRenderer", "field_71466_p",
      "func_175063_a", "(Ljava/lang/String;FFI)I", "func_78256_a",
      "func_147116_af", "func_147121_ag", "field_71467_ac",
      "net/minecraft/client/settings/KeyBinding", "field_74312_F", "field_74313_G", "field_74513_e",
      "net/minecraft/entity/player/InventoryPlayer", "field_71071_by", "func_70448_g",
      "net/minecraft/item/ItemStack", "func_77973_b" },
    // 4-8. 1.12.2 / 1.20.1 —— ESP 聚焦 1.8.9, 全部停用
    ESP_NONE, ESP_NONE, ESP_NONE, ESP_NONE, ESP_NONE,
};

static const int kEspMapCount = (int)(sizeof(kEspMaps) / sizeof(kEspMaps[0]));

//--------------------------------------------------------------------------
// 类加载辅助: 解决 Forge/launchwrapper 环境下的"双份类副本"问题。
//
// 问题: 游戏类由 launchwrapper 的 LaunchClassLoader (或 ModLauncher 的
//       TransformingClassLoader) 加载; 而 JNI FindClass 默认使用系统类
//       加载器, 会从 classpath 重新加载一份独立副本 (静态字段未初始化,
//       字段 ID 与游戏实例不通用), 导致 getMinecraft() 返回 null。
// 解决: 先找到游戏的类加载器, 再用 Class.forName(name, true, loader)
//       加载类, 保证与游戏使用同一份类。
//--------------------------------------------------------------------------

// findLoadedClass 按名查找已加载的类 (绕开 ModLauncher/launchwrapper
// 对 loadClass 的重写; 游戏类已加载时这是最可靠的获取方式)
static jclass FindLoadedClassByName(JNIEnv* env, jobject loader, const char* slashName)
{
    if (!loader) return NULL;
    jclass loaderCls = env->FindClass("java/lang/ClassLoader");
    if (!loaderCls) { env->ExceptionClear(); return NULL; }
    jmethodID flc = env->GetMethodID(loaderCls, "findLoadedClass",
                                     "(Ljava/lang/String;)Ljava/lang/Class;");
    if (!flc) { env->ExceptionClear(); return NULL; }
    // 斜杠名转点分名
    char dot[256];
    size_t n = strlen(slashName);
    if (n >= sizeof(dot)) n = sizeof(dot) - 1;
    for (size_t i = 0; i < n; ++i) dot[i] = (slashName[i] == '/') ? '.' : slashName[i];
    dot[n] = 0;
    jstring nm = env->NewStringUTF(dot);
    if (!nm) { env->ExceptionClear(); return NULL; }
    jclass c = (jclass)env->CallObjectMethod(loader, flc, nm);
    if (env->ExceptionCheck()) { env->ExceptionClear(); }
    env->DeleteLocalRef(nm);
    return c; // 可能为 NULL (未加载)
}

// 用指定加载器加载类: loader 非空 -> Class.forName (点分名, 初始化);
// loader 为空 -> FindClass (斜杠名)。失败时记录原因到 errMsg。
static jclass LoadClass(JNIEnv* env, const char* slashName, jobject loader,
                        jclass clsCls, jmethodID forName)
{
    if (loader) {
        // 强制清 pending exception: 防止污染 findLoadedClass (静默失败元凶)
        env->ExceptionClear();
        // 优先 findLoadedClass: 已加载的类直接拿 (绕开 loadClass 重写问题)
        jclass loaded = FindLoadedClassByName(env, loader, slashName);
        if (loaded) return loaded;
        // 诊断: findLoadedClass 未命中
        if (g_status) {
            snprintf(g_status->errMsg, sizeof(g_status->errMsg),
                     "flc(%s)=X loader=%p", slashName, (void*)loader);
            g_status->lastError = 205;
        }
    }
    if (loader && clsCls && forName) {
        // 斜杠名转点分名
        char dot[256];
        size_t n = strlen(slashName);
        if (n >= sizeof(dot)) n = sizeof(dot) - 1;
        for (size_t i = 0; i < n; ++i) dot[i] = (slashName[i] == '/') ? '.' : slashName[i];
        dot[n] = 0;
        jstring name = env->NewStringUTF(dot);
        if (!name) { env->ExceptionClear(); return NULL; }
        // 注意: initialize=false! 类通常已被游戏初始化过, 不需要 (也不能) 再次初始化;
        // initialize=true 在真机上可能触发 <clinit> 抛异常 (如主类初始化依赖未就绪)
        jclass c = (jclass)env->CallStaticObjectMethod(clsCls, forName, name, JNI_FALSE, loader);
        env->DeleteLocalRef(name);
        if (env->ExceptionCheck()) {
            // 记录异常类名 (如 ClassNotFoundException / ExceptionInInitializerError)
            jthrowable ex = env->ExceptionOccurred();
            env->ExceptionClear();
            jclass exCls = ex ? env->GetObjectClass(ex) : NULL;
            // 注意: getName 属于 java/lang/Class, 必须用 clsCls 取方法 ID!
            jmethodID getName = exCls ? env->GetMethodID(clsCls, "getName", "()Ljava/lang/String;") : NULL;
            jstring nm = getName ? (jstring)env->CallObjectMethod(exCls, getName) : NULL;
            const char* utf = nm ? env->GetStringUTFChars(nm, NULL) : NULL;
            if (g_status) {
                snprintf(g_status->errMsg, sizeof(g_status->errMsg),
                         "forName(%s) -> %s", dot, utf ? utf : "?");
                g_status->lastError = 202;
            }
            if (utf) env->ReleaseStringUTFChars(nm, utf);
            if (env->ExceptionCheck()) env->ExceptionClear(); // 必须清! 防止污染后续调用
            return NULL;
        }
        if (!c && g_status) {
            // 静默失败: CallStaticObjectMethod 返回 NULL 且无异常
            snprintf(g_status->errMsg, sizeof(g_status->errMsg),
                     "forName(%s) -> NULL(无异常)", dot);
            g_status->lastError = 204;
        }
        return c;
    }
    jclass c = env->FindClass(slashName);
    if (env->ExceptionCheck()) {
        // 记录异常类名, 精确诊断 (ClassNotFoundException / NoClassDefFoundError / VerifyError...)
        jthrowable ex = env->ExceptionOccurred();
        env->ExceptionClear();
        jclass exCls = ex ? env->GetObjectClass(ex) : NULL;
        jmethodID getName = exCls ? env->GetMethodID(env->FindClass("java/lang/Class"), "getName", "()Ljava/lang/String;") : NULL;
        jstring nm = getName ? (jstring)env->CallObjectMethod(exCls, getName) : NULL;
        const char* utf = nm ? env->GetStringUTFChars(nm, NULL) : NULL;
        if (g_status) {
            snprintf(g_status->errMsg, sizeof(g_status->errMsg),
                     "FindClass(%s) -> %s", slashName, utf ? utf : "?");
            g_status->lastError = 203;
        }
        if (utf) env->ReleaseStringUTFChars(nm, utf);
        if (env->ExceptionCheck()) env->ExceptionClear();
        return NULL;
    }
    if (!c && g_status) {
        // 静默失败: FindClass 返回 NULL 且无异常 (pending exception 污染?)
        snprintf(g_status->errMsg, sizeof(g_status->errMsg),
                 "FindClass(%s) -> NULL(无异常)", slashName);
        g_status->lastError = 204;
    }
    return c;
}

// 尝试从 launchwrapper 的 Launch.classLoader 拿游戏类加载器 (Forge 1.8.9 / 原版 1.8.x-1.12.x)
static jobject FindLaunchClassLoader(JNIEnv* env, jclass clsCls, jmethodID forName)
{
#ifdef NO_LAUNCH_LOADER
    (void)env; (void)clsCls; (void)forName;
    return NULL;
#else
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "L1:find-Launch");
    jclass launch = env->FindClass("net/minecraft/launchwrapper/Launch");
    if (!launch) { env->ExceptionClear(); return NULL; }
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "L2:Launch-ok");
    jfieldID cl = env->GetStaticFieldID(launch, "classLoader", "Lnet/minecraft/launchwrapper/LaunchClassLoader;");
    if (!cl) { env->ExceptionClear(); return NULL; }
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "L3:field-ok");
    jobject loader = env->GetStaticObjectField(launch, cl);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg),
             loader ? "L4:loader-ok" : "L4:loader-null");
    return loader; // 可能为 NULL (未设置)
#endif
}

// 兜底: 遍历所有 Java 线程, 找一个能加载游戏类的上下文类加载器
// (对 Forge 1.17+ / ModLauncher 环境有效: 主线程的 context loader 是
//  TransformingClassLoader, 能加载 net.minecraft.* )
static jobject FindThreadClassLoader(JNIEnv* env, jclass clsCls, jmethodID forName)
{
#ifdef NO_THREAD_LOADER
    (void)env; (void)clsCls; (void)forName;
    return NULL;
#else
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T0:start");
    jclass threadCls = env->FindClass("java/lang/Thread");
    if (!threadCls) { env->ExceptionClear(); return NULL; }
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T1:threadCls");
    jmethodID getAll = env->GetStaticMethodID(threadCls, "getAllStackTraces",
                                              "()Ljava/util/Map;");
    if (!getAll) { env->ExceptionClear(); return NULL; }
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T2:getAll");
    jobject map = env->CallStaticObjectMethod(threadCls, getAll);
    if (env->ExceptionCheck() || !map) { env->ExceptionClear(); return NULL; }
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T3:map");

    jclass mapCls = env->FindClass("java/util/Map");
    jclass setCls = env->FindClass("java/util/Set");
    jclass itCls  = env->FindClass("java/util/Iterator");
    if (!mapCls || !setCls || !itCls) { env->ExceptionClear(); return NULL; }
    jmethodID keySet = env->GetMethodID(mapCls, "keySet", "()Ljava/util/Set;");
    jmethodID iterator = env->GetMethodID(setCls, "iterator", "()Ljava/util/Iterator;");
    jmethodID hasNext = env->GetMethodID(itCls, "hasNext", "()Z");
    jmethodID next = env->GetMethodID(itCls, "next", "()Ljava/lang/Object;");
    jmethodID getCtx = env->GetMethodID(threadCls, "getContextClassLoader",
                                        "()Ljava/lang/ClassLoader;");
    if (!keySet || !iterator || !hasNext || !next || !getCtx) {
        env->ExceptionClear();
        return NULL;
    }

    jobject set = env->CallObjectMethod(map, keySet);
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T4:keySet");
    jobject it  = env->CallObjectMethod(set, iterator);
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T5:iterator");
    if (env->ExceptionCheck() || !it) { env->ExceptionClear(); return NULL; }

    DWORD tStart = GetTickCount();
    jobject found = NULL;
    jobject found2 = NULL; // 后备 loader (只能加载混淆名等非标准类)
    while (env->CallBooleanMethod(it, hasNext)) {
        if (GetTickCount() - tStart > 10000) break; // 10 秒超时保护
        if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T6:hasNext");
        if (env->ExceptionCheck()) { env->ExceptionClear(); break; }
        jobject thread = env->CallObjectMethod(it, next);
        if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T7:next");
        if (env->ExceptionCheck()) { env->ExceptionClear(); break; }
        jobject loader = env->CallObjectMethod(thread, getCtx);
        if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T8:getCtx");
        if (env->ExceptionCheck()) { env->ExceptionClear(); continue; }
        if (!loader) continue;
        // 测试这个加载器能否加载游戏主类。
        // 注意: 验证标准不能太弱——AppClassLoader 若 classpath 混入其他版本
        // 残留 jar (如能加载 1.8.9 的 ave), 会被误选。优先要求能加载
        // MCP/Mojang 名 net/minecraft/client/Minecraft (1.8.9~1.20.1 通用);
        // 只有全部 loader 都不行时, 才接受能加载其他 mcClass 的 loader。
        jclass mcProbe = LoadClass(env, "net/minecraft/client/Minecraft",
                                   loader, clsCls, forName);
        if (mcProbe) {
            env->DeleteLocalRef(mcProbe);
            found = loader;      // 首选: 能加载标准 Minecraft 类
            break;
        }
        // 后备: 能加载其他候选 (如 1.8.9 混淆名 ave)
        for (int i = 0; i < kMapCount && !found2; ++i) {
            if (strcmp(kAllMaps[i]->mcClass, "net/minecraft/client/Minecraft") == 0)
                continue; // 已测过
            jclass probe = LoadClass(env, kAllMaps[i]->mcClass, loader, clsCls, forName);
            if (probe) {
                env->DeleteLocalRef(probe);
                found2 = loader;
                break;
            }
        }
    }
    if (!found) found = found2; // 无首选时用后备
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "T9:done");
    if (env->ExceptionCheck()) env->ExceptionClear();
    return found;
#endif // NO_THREAD_LOADER
}

// 获取游戏类加载器 (返回 local ref, 调用者负责 DeleteLocalRef)
// 简化策略 (吸取真机教训):
//   1. launchwrapper Launch.classLoader —— 验证能否加载游戏类 (OptiFine 环境下
//      它只含库, 加载不了 ave 等游戏类, 必须验证!)
//   2. 验证失败 -> 直接用系统类加载器 (app loader, -cp 一定有游戏 jar)
//      (线程遍历在 OptiFine 环境会卡死, 弃用)
// 双份副本问题 (app loader 的类可能与游戏实例不同) 由 mcNull 切换逻辑兜底。
static jobject FindGameClassLoader(JNIEnv* env, jclass clsCls, jmethodID forName)
{
#ifdef NO_GAME_LOADER
    (void)env; (void)clsCls; (void)forName;
    return NULL;
#else
    // 1. Launch.classLoader —— 但必须先验证它能加载游戏类!
    jobject loader = FindLaunchClassLoader(env, clsCls, forName);
    if (loader) {
        bool canLoad = false;
        for (int i = 0; i < kMapCount && !canLoad; ++i) {
            jclass probe = LoadClass(env, kAllMaps[i]->mcClass, loader, clsCls, forName);
            if (probe) {
                env->DeleteLocalRef(probe);
                canLoad = true;
            }
        }
        if (canLoad) return loader;
        // 不能加载游戏类 -> 记录后走 app loader
        if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg),
                               "E4:launch-loader-cant-load-game");
        env->DeleteLocalRef(loader);
    }
    // 2. 线程遍历: 1.17+ ModLauncher 环境的主线程 context loader
    //    = TransformingClassLoader (游戏类加载器), 带 10 秒超时保护
    loader = FindThreadClassLoader(env, clsCls, forName);
    if (loader) return loader;
    // 3. 系统类加载器 (app loader, -cp 一定有游戏 jar)
    if (g_status) CopyName(g_status->errMsg, sizeof(g_status->errMsg), "E5:system-loader");
    jclass clCls = env->FindClass("java/lang/ClassLoader");
    if (!clCls) { env->ExceptionClear(); return NULL; }
    jmethodID getSys = env->GetStaticMethodID(clCls, "getSystemClassLoader",
                                              "()Ljava/lang/ClassLoader;");
    if (!getSys) { env->ExceptionClear(); return NULL; }
    jobject sys = env->CallStaticObjectMethod(clCls, getSys);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return sys; // 可能为 NULL (理论不会)
#endif
}

//--------------------------------------------------------------------------
// 环境探测: 检测 forge / optifine / fabric / launchwrapper
//--------------------------------------------------------------------------
static void DetectEnv(JNIEnv* env, jobject loader, jclass clsCls, jmethodID forName,
                      char* out, size_t cap)
{
    struct Mark { const char* cls; const char* tag; };
    static const Mark marks[] = {
        { "net/minecraftforge/fml/common/FMLCommonHandler",  "forge" },
        { "net/minecraftforge/fml/loading/FMLLoader",        "forge" },
        { "optifine/OptiFineClassTransformer",               "optifine" },
        { "net/optifine/Config",                             "optifine" },
        { "net/fabricmc/loader/FabricLoader",                "fabric" },
        { "net/minecraft/launchwrapper/Launch",              "launchwrapper" },
    };
    out[0] = 0;
    for (size_t i = 0; i < sizeof(marks) / sizeof(marks[0]); ++i) {
        jclass c = LoadClass(env, marks[i].cls, loader, clsCls, forName);
        if (c) {
            env->DeleteLocalRef(c);
            if (out[0]) {
                size_t n = strlen(out);
                if (n + strlen(marks[i].tag) + 2 < cap) {
                    out[n++] = '+';
                    strcpy(out + n, marks[i].tag);
                }
            } else {
                CopyName(out, cap, marks[i].tag);
            }
        }
    }
}

//--------------------------------------------------------------------------
// 解析结果 (ID 解析一次, 永久使用)
//--------------------------------------------------------------------------
struct Resolved {
    bool       ok;
    const char* name;
    jclass     mcClass, mopClass, typeClass, entityClass, livingClass;
    jclass     entityHitCls;      // getter 方式下的 EntityHitResult 类
    jclass     javaLangClass;
    jmethodID  getMinecraft, canAttackWithItem, isAliveMethod, isAttackable, classGetName;
    jmethodID  typeOfHitGetter, entityHitGetter;
    jfieldID   thePlayerField, mopField, typeOfHitField, entityHitField, entityConstField;
};

//--------------------------------------------------------------------------
// 用一套映射尝试解析, 全部成功才返回 true。
// loader: 游戏类加载器 (可能为 NULL, 此时用 FindClass)
//--------------------------------------------------------------------------
static void NoteErr(const char* mapName, const char* why)
{
    if (g_status) {
        snprintf(g_status->errMsg, sizeof(g_status->errMsg), "%s: %s", mapName, why);
        g_status->lastError = 201;
    }
}

static bool ResolveWith(JNIEnv* env, const JniMap& m, Resolved& r,
                        jobject loader, jclass clsCls, jmethodID forName)
{
    memset(&r, 0, sizeof(r));

    jclass mc  = LoadClass(env, m.mcClass, loader, clsCls, forName);
    jclass mop = LoadClass(env, m.mopClass, loader, clsCls, forName);
    jclass typ = LoadClass(env, m.typeClass, loader, clsCls, forName);
    jclass ent = LoadClass(env, m.entityClass, loader, clsCls, forName);
    jclass liv = LoadClass(env, m.livingClass, loader, clsCls, forName);
    jclass jlc = env->FindClass("java/lang/Class");
    if (!mc || !mop || !typ || !ent || !liv || !jlc) {
        AppendFail(m.name);
        AppendFail(":cls ");
        if (g_status && (g_status->lastError == 202 || g_status->lastError == 203)) {
            // LoadClass 已记录详情 (forName/FindClass 异常), 加 map 名前缀
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s: %s", m.name, g_status->errMsg);
            CopyName(g_status->errMsg, sizeof(g_status->errMsg), tmp);
        } else {
            NoteErr(m.name, "FindClass 失败");
        }
        env->ExceptionClear();
        return false;
    }

    jmethodID getMc = env->GetStaticMethodID(mc, m.getMinecraft, m.mcSig);
    jmethodID alive = env->GetMethodID(ent, m.isAliveMethod, "()Z");
    jmethodID name  = env->GetMethodID(jlc, "getName", "()Ljava/lang/String;");
    jfieldID  pl    = env->GetFieldID(mc, m.thePlayerField, m.playerFieldSig);
    jfieldID  mopF  = env->GetFieldID(mc, m.mopField, m.mopFieldSig);
    if (!getMc || !alive || !name || !pl || !mopF) {
        NoteErr(m.name, "成员 ID 解析失败");
        AppendFail(m.name);
        AppendFail(":member ");
        env->ExceptionClear();
        return false;
    }

    // 命中类型: 字段方式 或 getter 方式
    jmethodID hitG = NULL;
    jfieldID  hitF = NULL;
    if (m.typeOfHitGetter) {
        hitG = env->GetMethodID(mop, m.typeOfHitGetter, m.typeOfHitSig);
        if (!hitG) { env->ExceptionClear(); return false; }
    } else {
        hitF = env->GetFieldID(mop, m.typeOfHitField, m.typeOfHitSig);
        if (!hitF) { env->ExceptionClear(); return false; }
    }

    // 命中实体: 字段方式 或 getter 方式 (getter 定义在 EntityHitResult 上)
    jclass    ehr = NULL;
    jmethodID entG = NULL;
    jfieldID  entF = NULL;
    if (m.entityHitGetter) {
        ehr = LoadClass(env, m.entityHitClass, loader, clsCls, forName);
        if (!ehr) { env->ExceptionClear(); return false; }
        entG = env->GetMethodID(ehr, m.entityHitGetter, m.entityHitSig);
        if (!entG) { env->ExceptionClear(); return false; }
    } else {
        entF = env->GetFieldID(mop, m.entityHitField, m.entityHitSig);
        if (!entF) { env->ExceptionClear(); return false; }
    }

    // 能否攻击 (可空) 与 可否被攻击 (可空)
    jmethodID atk = NULL;
    if (m.canAttackWithItem) {
        atk = env->GetMethodID(ent, m.canAttackWithItem, "()Z");
        if (!atk) { env->ExceptionClear(); return false; }
    }
    jmethodID atkb = NULL;
    if (m.isAttackable) {
        atkb = env->GetMethodID(ent, m.isAttackable, "()Z");
        if (!atkb) { env->ExceptionClear(); return false; }
    }

    // 枚举常量 (支持备用名)
    jfieldID entC = env->GetStaticFieldID(typ, m.entityConstField, m.entityConstSig);
    if (!entC && m.entityConstAlt) {
        env->ExceptionClear();
        entC = env->GetStaticFieldID(typ, m.entityConstAlt, m.entityConstSig);
    }
    if (!entC) { env->ExceptionClear(); return false; }

    r.ok               = true;
    r.name             = m.name;
    r.mcClass          = mc;
    r.mopClass         = mop;
    r.typeClass        = typ;
    r.entityClass      = ent;
    r.livingClass      = liv;
    r.entityHitCls     = ehr;
    r.javaLangClass    = jlc;
    r.getMinecraft     = getMc;
    r.canAttackWithItem = atk;
    r.isAliveMethod    = alive;
    r.isAttackable     = atkb;
    r.classGetName     = name;
    r.thePlayerField   = pl;
    r.mopField         = mopF;
    r.typeOfHitGetter  = hitG;
    r.typeOfHitField   = hitF;
    r.entityHitGetter  = entG;
    r.entityHitField   = entF;
    r.entityConstField = entC;
    return true;
}

//============================================================================
// ESP 数据模型 + 解析 (独立于核心 canAttack, 失败不阻断)
// 字段双通道: GetFieldID(带签名) 优先, 失败走 Java 反射 getDeclaredField。
// 解析由 GlRenderWorker 线程执行, 结果转 global ref 供渲染 hook 线程共用。
//============================================================================

#define MAX_ESP_ENTITIES 256

struct EspEntity {
    double  x, y, z;
    float   width, height;
    float   health, maxHealth;
    bool    alive;
    bool    isPlayer;
    bool    isSelf;
    char    name[32];
};

struct EspResolved {
    bool        ok;
    jclass      mcClass, worldClass, entityClass, livingClass, playerClass;
    jclass      listClass, clsCls;
    jmethodID   getMinecraft;
    jfieldID    theWorldField, entityListField;
    jfieldID    thePlayerField;   // 用于排除玩家自己 (isSelf)
    jfieldID    posXField, posYField, posZField, widthField, heightField, isDeadField;
    jmethodID   getNameMethod, getHealthMethod, getMaxHealthMethod;
    jmethodID   listSize, listGet;
    // 自建相机投影 (菜单打开时游戏已切 GUI 正交矩阵, 需从玩家重建 3D 相机)
    jfieldID    yawField, pitchField;
    jfieldID    gameSettingsField, fovField;
    jmethodID   getEyeHeightMethod;
    // 菜单暂停视角 (菜单打开时清零 mouseHelper.deltaX/deltaY + 消耗 Mouse.getDX 累积)
    jfieldID    mouseHelperField, deltaXField, deltaYField;
    // 游戏字体渲染 (菜单文字用游戏 FontRenderer, 原生清晰无乱码)
    jfieldID    fontRendererObjField;
    jmethodID   drawStringShadowMethod;
    jmethodID   getStringWidthMethod;
    jclass      fontRendererClass;
    jobject     fontRendererObj;   // global ref: 游戏 FontRenderer 实例
    // LWJGL Mouse 静态类 (菜单打开时 getDX/getDY 消耗累积)
    jmethodID   mouseGetDX, mouseGetDY;
    // 自动连点 (AC): 用游戏自身方法触发点击
    jmethodID   clickMouseMethod, rightClickMouseMethod;  // Minecraft 方法 ()V
    jfieldID    rightClickDelayTimerField;                 // Minecraft 字段 (I)
    jclass      keyBindingClass;                           // KeyBinding 类 (global ref)
    jfieldID    keyBindAttackField, keyBindUseItemField;   // GameSettings 字段
    jfieldID    keyBindPressedField;                       // KeyBinding.pressed 字段 (Z)
    jobject     keyBindAttackObj, keyBindUseItemObj;       // KeyBinding 实例 (global ref)
    // AC 右键 Use 模式 (食物/药水/放置检测)
    jfieldID    inventoryField;             // EntityPlayer.inventory (InventoryPlayer)
    jclass      inventoryClass;             // net/minecraft/entity/player/InventoryPlayer
    jmethodID   getCurrentItemMethod;       // InventoryPlayer.getCurrentItem -> ItemStack
    jclass      itemStackClass;             // net/minecraft/item/ItemStack
    jmethodID   getItemMethod;              // ItemStack.getItem -> Item
    jclass      itemFoodClass, itemPotionClass, itemBlockClass;  // Item 子类
    // 反射兜底 (theWorld 引用类型字段签名依赖类名, GetFieldID 可能失败)
    jmethodID   classGetDeclaredField, fieldSetAccessible;
    jmethodID   fieldGet, fieldGetDouble, fieldGetFloat, fieldGetBoolean;
    jobject     theWorldReflField;   // 反射拿到的 Minecraft.theWorld Field 对象 (可为 NULL)
};

static EspResolved      g_espRes;          // 全局解析结果 (jclass 为 global ref)
static volatile LONG    g_espResReady = 0; // 1 = 解析完成可用
static JavaVM*          g_vm = NULL;       // 渲染 hook 线程用 (attach 用)

static void NoteEspMsg(const char* why)
{
    if (g_espStatus) CopyName(g_espStatus->errMsg, sizeof(g_espStatus->errMsg), why);
}

// 反射获取字段 (Class.getDeclaredField + setAccessible), 返回 Field 对象
static jobject ResolveFieldRefl(JNIEnv* env, jclass cls, const char* name,
                                jclass clsCls, jmethodID getDeclaredField,
                                jmethodID setAccessible)
{
    if (!cls || !getDeclaredField) return NULL;
    jstring nm = env->NewStringUTF(name);
    if (!nm) { env->ExceptionClear(); return NULL; }
    jobject field = env->CallObjectMethod(cls, getDeclaredField, nm);
    env->DeleteLocalRef(nm);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return NULL; }
    if (!field) return NULL;
    if (setAccessible) {
        env->CallVoidMethod(field, setAccessible, JNI_TRUE);
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    return field;
}

// 通用字段读取: GetFieldID 优先, 反射 Field.get* 兜底
static double ReadFieldDouble(JNIEnv* env, jobject obj, jfieldID fid,
                              jobject reflField, jmethodID fieldGetDouble)
{
    if (fid) return (double)env->GetDoubleField(obj, fid);
    if (reflField && fieldGetDouble) {
        jdouble v = env->CallDoubleMethod(reflField, fieldGetDouble, obj);
        if (env->ExceptionCheck()) env->ExceptionClear();
        return (double)v;
    }
    return 0.0;
}

static float ReadFieldFloat(JNIEnv* env, jobject obj, jfieldID fid,
                            jobject reflField, jmethodID fieldGetFloat)
{
    if (fid) return (float)env->GetFloatField(obj, fid);
    if (reflField && fieldGetFloat) {
        jfloat v = env->CallFloatMethod(reflField, fieldGetFloat, obj);
        if (env->ExceptionCheck()) env->ExceptionClear();
        return (float)v;
    }
    return 0.0f;
}

static bool ReadFieldBool(JNIEnv* env, jobject obj, jfieldID fid,
                          jobject reflField, jmethodID fieldGetBoolean)
{
    if (fid) return env->GetBooleanField(obj, fid) != 0;
    if (reflField && fieldGetBoolean) {
        jboolean v = env->CallBooleanMethod(reflField, fieldGetBoolean, obj);
        if (env->ExceptionCheck()) env->ExceptionClear();
        return v != 0;
    }
    return false;
}

// 解析 ESP 映射 (在成功解析了 JniMap m 之后调用; e 是该映射的 ESP 表)
// 类名来自 EspMap (每套命名体系各自指定: MCP 名 / 混淆名)
static bool ResolveEsp(JNIEnv* env, jobject loader, jclass clsCls, jmethodID forName,
                       const JniMap& m, const EspMap& e, EspResolved& r)
{
    memset(&r, 0, sizeof(r));
    env->ExceptionClear();

    r.mcClass     = LoadClass(env, m.mcClass, loader, clsCls, forName);
    r.worldClass  = LoadClass(env, e.worldClass, loader, clsCls, forName);
    r.entityClass = LoadClass(env, e.entityClass, loader, clsCls, forName);
    r.livingClass = LoadClass(env, e.livingClass, loader, clsCls, forName);
    r.playerClass = LoadClass(env, e.playerClass, loader, clsCls, forName);
    r.listClass   = env->FindClass("java/util/List");
    r.clsCls      = clsCls;
    if (!r.mcClass || !r.worldClass || !r.entityClass || !r.livingClass || !r.listClass) {
        env->ExceptionClear();
        NoteEspMsg("esp:cls");
        return false;
    }

    r.getMinecraft = env->GetStaticMethodID(r.mcClass, m.getMinecraft, m.mcSig);
    r.listSize = env->GetMethodID(r.listClass, "size", "()I");
    r.listGet  = env->GetMethodID(r.listClass, "get", "(I)Ljava/lang/Object;");
    if (env->ExceptionCheck()) env->ExceptionClear();

    // 反射工具 (仅当有引用类型字段需要兜底时用到)
    jclass fieldCls = env->FindClass("java/lang/reflect/Field");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.classGetDeclaredField = env->GetMethodID(clsCls, "getDeclaredField",
                                               "(Ljava/lang/String;)Ljava/lang/reflect/Field;");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.fieldSetAccessible = fieldCls ? env->GetMethodID(fieldCls, "setAccessible", "(Z)V") : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.fieldGet          = fieldCls ? env->GetMethodID(fieldCls, "get", "(Ljava/lang/Object;)Ljava/lang/Object;") : NULL;
    r.fieldGetDouble    = fieldCls ? env->GetMethodID(fieldCls, "getDouble", "(Ljava/lang/Object;)D") : NULL;
    r.fieldGetFloat     = fieldCls ? env->GetMethodID(fieldCls, "getFloat", "(Ljava/lang/Object;)F") : NULL;
    r.fieldGetBoolean   = fieldCls ? env->GetMethodID(fieldCls, "getBoolean", "(Ljava/lang/Object;)Z") : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();

    // Minecraft.theWorld: GetFieldID 优先, 反射兜底
    if (e.theWorld) {
        if (e.theWorldSig) {
            r.theWorldField = env->GetFieldID(r.mcClass, e.theWorld, e.theWorldSig);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        if (!r.theWorldField) {
            r.theWorldReflField = ResolveFieldRefl(env, r.mcClass, e.theWorld,
                                                   clsCls, r.classGetDeclaredField,
                                                   r.fieldSetAccessible);
            if (r.theWorldReflField)
                r.theWorldReflField = env->NewGlobalRef(r.theWorldReflField);
        }
    }
    if (!r.theWorldField && !r.theWorldReflField) {
        NoteEspMsg("esp:theWorld");
        return false;
    }

    // Minecraft.thePlayer (排除自己用)
    if (m.thePlayerField) {
        r.thePlayerField = env->GetFieldID(r.mcClass, m.thePlayerField, m.playerFieldSig);
        if (env->ExceptionCheck()) env->ExceptionClear();
    }

    // World.loadedEntityList (List 类型签名固定, GetFieldID 直接成功)
    if (e.loadedEntityList) {
        r.entityListField = env->GetFieldID(r.worldClass, e.loadedEntityList,
                                            e.loadedEntityListSig ? e.loadedEntityListSig
                                                                  : "Ljava/util/List;");
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    if (!r.entityListField) {
        NoteEspMsg("esp:entityList");
        return false;
    }

    // 实体字段 (基本类型签名固定, 无反射兜底需求)
    r.posXField = env->GetFieldID(r.entityClass, e.posX, "D");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.posYField = env->GetFieldID(r.entityClass, e.posY, "D");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.posZField = env->GetFieldID(r.entityClass, e.posZ, "D");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.widthField  = env->GetFieldID(r.entityClass, e.width, "F");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.heightField = env->GetFieldID(r.entityClass, e.height, "F");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.isDeadField = env->GetFieldID(r.entityClass, e.isDead, "Z");
    if (env->ExceptionCheck()) env->ExceptionClear();

    // 实体方法
    r.getNameMethod   = env->GetMethodID(r.entityClass, e.getName, "()Ljava/lang/String;");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.getHealthMethod = env->GetMethodID(r.livingClass, e.getHealth, "()F");
    if (env->ExceptionCheck()) env->ExceptionClear();
    r.getMaxHealthMethod = env->GetMethodID(r.livingClass, e.getMaxHealth, "()F");
    if (env->ExceptionCheck()) env->ExceptionClear();

    // 自建相机投影字段 (失败不阻断 ESP 主链路, 缺相机时 ESP 不画但数据照读)
    if (e.rotationYaw) {
        r.yawField = env->GetFieldID(r.entityClass, e.rotationYaw, "F");
        if (env->ExceptionCheck()) env->ExceptionClear();
        r.pitchField = env->GetFieldID(r.entityClass, e.rotationPitch, "F");
        if (env->ExceptionCheck()) env->ExceptionClear();
        r.getEyeHeightMethod = env->GetMethodID(r.entityClass, e.eyeHeight, "()F");
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    if (e.gameSettings) {
        jclass gsClass = LoadClass(env, e.gameSettingsClass, loader, clsCls, forName);
        if (gsClass) {
            r.gameSettingsField = env->GetFieldID(r.mcClass, e.gameSettings, e.gameSettingsSig);
            if (env->ExceptionCheck()) env->ExceptionClear();
            r.fovField = env->GetFieldID(gsClass, e.fovSetting, "F");
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(gsClass);
        } else {
            env->ExceptionClear();
        }
    }
    // 菜单暂停视角: Minecraft.mouseHelper -> MouseHelper.deltaX/deltaY (int)
    if (e.mouseHelper) {
        char sig[256];
        snprintf(sig, sizeof(sig), "L%s;", e.mouseHelperClass);
        r.mouseHelperField = env->GetFieldID(r.mcClass, e.mouseHelper, sig);
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (r.mouseHelperField) {
            jclass mhCls = LoadClass(env, e.mouseHelperClass, loader, clsCls, forName);
            if (mhCls) {
                r.deltaXField = env->GetFieldID(mhCls, e.deltaX, "I");
                if (env->ExceptionCheck()) env->ExceptionClear();
                r.deltaYField = env->GetFieldID(mhCls, e.deltaY, "I");
                if (env->ExceptionCheck()) env->ExceptionClear();
                env->DeleteLocalRef(mhCls);
            } else {
                env->ExceptionClear();
            }
        }
    }
    // 游戏字体: Minecraft.fontRendererObj -> FontRenderer.drawStringWithShadow
    if (e.fontRendererObj) {
        char sig[256];
        snprintf(sig, sizeof(sig), "L%s;", e.fontRendererClass);
        r.fontRendererObjField = env->GetFieldID(r.mcClass, e.fontRendererObj, sig);
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (r.fontRendererObjField) {
            r.fontRendererClass = LoadClass(env, e.fontRendererClass, loader, clsCls, forName);
            if (r.fontRendererClass) {
                r.drawStringShadowMethod = env->GetMethodID(r.fontRendererClass,
                                                            e.drawStringShadow,
                                                            e.drawStringShadowSig);
                if (env->ExceptionCheck()) env->ExceptionClear();
                r.getStringWidthMethod = env->GetMethodID(r.fontRendererClass,
                                                          e.getStringWidth,
                                                          "(Ljava/lang/String;)I");
                if (env->ExceptionCheck()) env->ExceptionClear();
            } else {
                env->ExceptionClear();
            }
            // 取 FontRenderer 实例 (global ref, 供渲染线程直接画文字)
            jobject mcInst = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
            if (env->ExceptionCheck()) env->ExceptionClear();
            jobject fr = mcInst ? env->GetObjectField(mcInst, r.fontRendererObjField) : NULL;
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (fr) {
                r.fontRendererObj = env->NewGlobalRef(fr);
                env->DeleteLocalRef(fr);
            }
            if (mcInst) env->DeleteLocalRef(mcInst);
        }
    }
    // 自动连点 (AC): Minecraft.clickMouse/rightClickMouse + GameSettings.keyBind* + KeyBinding.pressed
    if (e.clickMouse) {
        r.clickMouseMethod = env->GetMethodID(r.mcClass, e.clickMouse, "()V");
        if (env->ExceptionCheck()) env->ExceptionClear();
        r.rightClickMouseMethod = env->GetMethodID(r.mcClass, e.rightClickMouse, "()V");
        if (env->ExceptionCheck()) env->ExceptionClear();
        r.rightClickDelayTimerField = env->GetFieldID(r.mcClass, e.rightClickDelayTimer, "I");
        if (env->ExceptionCheck()) env->ExceptionClear();
        // KeyBinding 类 + pressed 字段
        r.keyBindingClass = LoadClass(env, e.keyBindingClass, loader, clsCls, forName);
        if (r.keyBindingClass) {
            r.keyBindPressedField = env->GetFieldID(r.keyBindingClass, e.pressed, "Z");
            if (env->ExceptionCheck()) env->ExceptionClear();
        } else {
            env->ExceptionClear();
        }
        // GameSettings.keyBindAttack / keyBindUseItem -> KeyBinding 实例 (global ref)
        jclass gsCls = LoadClass(env, e.gameSettingsClass, loader, clsCls, forName);
        jobject mcInst = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
        if (env->ExceptionCheck()) env->ExceptionClear();
        jobject gsInst = mcInst ? env->GetObjectField(mcInst, r.gameSettingsField) : NULL;
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (gsCls && gsInst) {
            char kbsig[128];
            snprintf(kbsig, sizeof(kbsig), "L%s;", e.keyBindingClass);
            jfieldID atkF = env->GetFieldID(gsCls, e.keyBindAttack, kbsig);
            if (env->ExceptionCheck()) env->ExceptionClear();
            jfieldID useF = env->GetFieldID(gsCls, e.keyBindUseItem, kbsig);
            if (env->ExceptionCheck()) env->ExceptionClear();
            jobject atkO = atkF ? env->GetObjectField(gsInst, atkF) : NULL;
            if (env->ExceptionCheck()) env->ExceptionClear();
            jobject useO = useF ? env->GetObjectField(gsInst, useF) : NULL;
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (atkO) { r.keyBindAttackObj = env->NewGlobalRef(atkO); env->DeleteLocalRef(atkO); }
            if (useO) { r.keyBindUseItemObj = env->NewGlobalRef(useO); env->DeleteLocalRef(useO); }
        }
        if (gsInst) env->DeleteLocalRef(gsInst);
        if (mcInst) env->DeleteLocalRef(mcInst);
        if (gsCls) env->DeleteLocalRef(gsCls);
    }

    // AC 右键 Use/Place 模式: 检测手持物品 (类名/字段名/方法名走映射表, 随命名体系)
    if (e.inventory) {
        r.inventoryClass = LoadClass(env, e.inventoryClass, loader, clsCls, forName);
        if (r.inventoryClass) {
            char invSig[256];
            snprintf(invSig, sizeof(invSig), "L%s;", e.inventoryClass);
            r.inventoryField = env->GetFieldID(r.playerClass, e.inventory, invSig);
            if (env->ExceptionCheck()) env->ExceptionClear();
            r.getCurrentItemMethod = env->GetMethodID(r.inventoryClass, e.getCurrentItem,
                                                      "()Lnet/minecraft/item/ItemStack;");
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        r.itemStackClass = LoadClass(env, e.itemStackClass, loader, clsCls, forName);
        if (r.itemStackClass) {
            r.getItemMethod = env->GetMethodID(r.itemStackClass, e.getItem,
                                               "()Lnet/minecraft/item/Item;");
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        r.itemFoodClass   = LoadClass(env, "net/minecraft/item/ItemFood", loader, clsCls, forName);
        r.itemPotionClass = LoadClass(env, "net/minecraft/item/ItemPotion", loader, clsCls, forName);
        r.itemBlockClass  = LoadClass(env, "net/minecraft/item/ItemBlock", loader, clsCls, forName);
        if (env->ExceptionCheck()) env->ExceptionClear();
        // 诊断: 物品识别链路是否解析成功 (PLACE/USE 模式依赖)
        DiagLog("esp ac-item: invCls=%p invF=%p currM=%p stackCls=%p getItemM=%p food=%p potion=%p block=%p",
                (void*)r.inventoryClass, (void*)r.inventoryField,
                (void*)r.getCurrentItemMethod, (void*)r.itemStackClass,
                (void*)r.getItemMethod, (void*)r.itemFoodClass,
                (void*)r.itemPotionClass, (void*)r.itemBlockClass);
    }

    if (!r.posXField || !r.posYField || !r.posZField || !r.widthField ||
        !r.heightField || !r.isDeadField || !r.getNameMethod || !r.getMinecraft) {
        NoteEspMsg("esp:member");
        return false;
    }

    r.ok = true;
    return true;
}

// 把解析结果转 global ref (供渲染 hook 线程跨线程使用)
static void GlobalRefEsp(JNIEnv* env, EspResolved& r)
{
    #define GR(expr) do { if (expr) (expr) = (__typeof__(expr))env->NewGlobalRef(expr); } while (0)
    GR(r.mcClass); GR(r.worldClass); GR(r.entityClass); GR(r.livingClass);
    GR(r.playerClass); GR(r.listClass); GR(r.clsCls);
    GR(r.keyBindingClass);
    GR(r.inventoryClass); GR(r.itemStackClass);
    GR(r.itemFoodClass); GR(r.itemPotionClass); GR(r.itemBlockClass);
    #undef GR
}

// 遍历世界实体列表, 收集 ESP 数据 (渲染每帧调用; st 可 NULL)
// 返回收集到的实体数; camX/Y/Z 为相机位置, range 为绘制范围, onlyPlayers 过滤
static int CollectEntities(JNIEnv* env, const EspResolved& r, EspEntity* out, int maxOut,
                           double camX, double camY, double camZ,
                           double range, bool onlyPlayers, EspStatus* st)
{
    int count = 0;
    int livingN = 0;
    if (env->PushLocalFrame(64) < 0) return 0;

    jobject mc = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (!mc) { env->PopLocalFrame(NULL); return 0; }

    jobject world = r.theWorldField
        ? env->GetObjectField(mc, r.theWorldField)
        : (r.theWorldReflField && r.fieldGet
            ? env->CallObjectMethod(r.theWorldReflField, r.fieldGet, mc)
            : NULL);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (!world) { env->PopLocalFrame(NULL); return 0; }

    jobject list = env->GetObjectField(world, r.entityListField);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (!list) { env->PopLocalFrame(NULL); return 0; }

    // 玩家自己 (排除用)
    jobject selfPlayer = r.thePlayerField ? env->GetObjectField(mc, r.thePlayerField) : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();

    jint n = env->CallIntMethod(list, r.listSize);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (n > maxOut) n = maxOut;

    for (jint i = 0; i < n && count < maxOut; ++i) {
        jobject e = env->CallObjectMethod(list, r.listGet, i);
        if (env->ExceptionCheck()) { env->ExceptionClear(); continue; }
        if (!e) continue;

        EspEntity& d = out[count];
        d.x = ReadFieldDouble(env, e, r.posXField, NULL, NULL);
        d.y = ReadFieldDouble(env, e, r.posYField, NULL, NULL);
        d.z = ReadFieldDouble(env, e, r.posZField, NULL, NULL);
        d.width  = ReadFieldFloat(env, e, r.widthField, NULL, NULL);
        d.height = ReadFieldFloat(env, e, r.heightField, NULL, NULL);
        d.alive   = !ReadFieldBool(env, e, r.isDeadField, NULL, NULL);
        d.isPlayer = r.playerClass ? (env->IsInstanceOf(e, r.playerClass) != 0) : false;
        d.isSelf   = (selfPlayer && env->IsSameObject(e, selfPlayer)) != 0;
        d.health = 0.0f; d.maxHealth = 0.0f;
        if (env->IsInstanceOf(e, r.livingClass)) {
            livingN++;
            if (r.getHealthMethod) {
                d.health = (float)env->CallFloatMethod(e, r.getHealthMethod);
                if (env->ExceptionCheck()) env->ExceptionClear();
                d.maxHealth = (float)env->CallFloatMethod(e, r.getMaxHealthMethod);
                if (env->ExceptionCheck()) env->ExceptionClear();
            }
        }
        d.name[0] = 0;
        if (r.getNameMethod) {
            jstring nm = (jstring)env->CallObjectMethod(e, r.getNameMethod);
            if (env->ExceptionCheck()) env->ExceptionClear();
            const char* utf = nm ? env->GetStringUTFChars(nm, NULL) : NULL;
            if (utf) {
                size_t k = strlen(utf);
                if (k >= sizeof(d.name)) k = sizeof(d.name) - 1;
                memcpy(d.name, utf, k);
                d.name[k] = 0;
                env->ReleaseStringUTFChars(nm, utf);
            }
            if (nm) env->DeleteLocalRef(nm);
        }
        count++;
    }
    env->DeleteLocalRef(selfPlayer);
    env->DeleteLocalRef(list);
    env->PopLocalFrame(NULL);

    if (st) {
        st->entityCount = count;
        st->livingCount = livingN;
        if (count > 0) {
            CopyName(st->firstEntityName, sizeof(st->firstEntityName), out[0].name);
            st->firstEntityX = out[0].x;
            st->firstEntityY = out[0].y;
            st->firstEntityZ = out[0].z;
        }
    }
    return count;
}

//--------------------------------------------------------------------------
// 崩溃捕获器: 未处理异常时写 崩溃地址/模块 到诊断日志, 精确定位崩溃点
// (进程仍会终止, 但日志能告诉我们崩在哪)
//--------------------------------------------------------------------------
static void DiagLogCrashInfo(const char* stage)
{
    DiagLog("stage=%s phantom=%p opengl32=%p jvm=%p",
            stage,
            (void*)GetModuleHandleA("Phantom.dll"),
            (void*)GetModuleHandleA("opengl32.dll"),
            (void*)GetModuleHandleA("jvm.dll"));
}

static LONG WINAPI CrashFilter(EXCEPTION_POINTERS* ep)
{
    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    void* addr = er->ExceptionAddress;
    // 判断崩溃地址在哪个模块内
    const char* in = "?";
    HMODULE m;
    if (m = GetModuleHandleA("Phantom.dll"),
        addr >= (void*)m && addr < (void*)((BYTE*)m + 0x100000)) in = "Phantom.dll";
    else if (m = GetModuleHandleA("opengl32.dll"),
        addr >= (void*)m && addr < (void*)((BYTE*)m + 0x40000)) in = "opengl32.dll";
    else if (m = GetModuleHandleA("jvm.dll"),
        addr >= (void*)m && addr < (void*)((BYTE*)m + 0x400000)) in = "jvm.dll";
    else if (m = GetModuleHandleA("ig9icd64.dll"), (BYTE*)addr >= (BYTE*)m &&
             (BYTE*)addr < (BYTE*)m + 0x2000000) in = "ig9icd64.dll(Intel驱动)";
    DiagLog("CRASH code=0x%X addr=%p in=%s", (unsigned)er->ExceptionCode, addr, in);
    DiagLogCrashInfo("crash");
    return EXCEPTION_EXECUTE_HANDLER; // 进程终止 (日志已写)
}

//--------------------------------------------------------------------------
// 拷贝字符串到状态结构 (保证以 \0 结尾)
//--------------------------------------------------------------------------
static void CopyName(char* dst, size_t cap, const char* src)
{
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = 0; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
}

//--------------------------------------------------------------------------
// 文件诊断日志 (崩溃时进程死了共享内存读不到, 用文件定位崩溃阶段)
// 写到系统临时目录 PhantomDiag_<pid>.log; 每次追加写
//--------------------------------------------------------------------------
static void DiagLog(const char* fmt, ...)
{
    char path[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    if (GetTempPathA(MAX_PATH, path)) {
        char name[128];
        snprintf(name, sizeof(name), "PhantomDiag_%lu.log", (unsigned long)pid);
        size_t n = strlen(path);
        if (n + strlen(name) < MAX_PATH) memcpy(path + n, name, strlen(name) + 1);
        else return;
    } else {
        snprintf(path, sizeof(path), "PhantomDiag_%lu.log", (unsigned long)pid);
    }
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char line[640];
        int ln = snprintf(line, sizeof(line), "[%lu] %s\n",
                          (unsigned long)GetTickCount(), msg);
        DWORD wr;
        WriteFile(f, line, ln > 0 ? (DWORD)ln : 0, &wr, NULL);
        CloseHandle(f);
    }
}

//--------------------------------------------------------------------------
// UDP 上报: 向本机 35785 端口发送 1 字节 (0x31='1'=可以攻击 / 0x30='0'=不可以)
//--------------------------------------------------------------------------
static void SendCanAttack(int canAttack)
{
    if (g_sock == INVALID_SOCKET) return;
    char b = canAttack ? '1' : '0';
    sendto(g_sock, &b, 1, 0, (const struct sockaddr*)&g_dst, sizeof(g_dst));
}

//--------------------------------------------------------------------------
// 每帧更新: 计算 "是否能攻击" 并写入共享内存
//--------------------------------------------------------------------------
static void UpdateStatus(JNIEnv* env, const Resolved& r)
{
    if (!g_status) return;

    if (env->PushLocalFrame(32) < 0) {
        g_status->lastError = 100; // 本地引用栈溢出
        return;
    }
    g_status->lastError = 0;

    jobject mc = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
    if (env->ExceptionCheck()) {
        // 记录异常类名, 便于诊断 (如双份类副本 / 类初始化失败)
        jthrowable ex = env->ExceptionOccurred();
        env->ExceptionClear();
        jclass exCls = ex ? env->GetObjectClass(ex) : NULL;
        jstring nm = exCls ? (jstring)env->CallObjectMethod(exCls, r.classGetName) : NULL;
        const char* utf = nm ? env->GetStringUTFChars(nm, NULL) : NULL;
        CopyName(g_status->errMsg, sizeof(g_status->errMsg), utf);
        if (utf) env->ReleaseStringUTFChars(nm, utf);
        g_status->lastError = 101;
    }
    if (!mc) {
        // 游戏尚未初始化 (主类未加载 / 双份类副本问题)
        g_status->inGame    = 0;
        g_status->canAttack = 0;
        g_status->hitType   = 0;
        g_status->mcNull    = 1;   // 标记: getMinecraft() 拿不到对象
        g_status->tick++;          // 即使拿不到主类也计数, 便于判断 worker 是否存活
        env->PopLocalFrame(NULL);
        return;
    }
    g_status->mcNull = 0;

    jobject player = env->GetObjectField(mc, r.thePlayerField);
    jobject mop    = env->GetObjectField(mc, r.mopField);
    if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 102; }

    g_status->inGame = (player != NULL);

    if (!player || !mop) {
        g_status->canAttack      = 0;
        g_status->hitType        = 0;
        g_status->targetLiving   = 0;
        g_status->targetAlive    = 0;
        g_status->targetIsPlayer = 0;
        CopyName(g_status->targetName, sizeof(g_status->targetName), NULL);
        g_status->tick++;
        env->PopLocalFrame(NULL);
        return;
    }

    // 命中类型: 0=miss 1=block 2=entity (字段方式或 getter 方式)
    jobject typeObj = r.typeOfHitGetter
        ? env->CallObjectMethod(mop, r.typeOfHitGetter)
        : env->GetObjectField(mop, r.typeOfHitField);
    jobject entConst = env->GetStaticObjectField(r.typeClass, r.entityConstField);
    if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 103; }

    int hit = 0;
    if (typeObj) {
        if (entConst && env->IsSameObject(typeObj, entConst)) hit = 2;
        else hit = 1; // BLOCK 或 MISS
    }
    g_status->hitType = hit;

    // 命中实体: 仅当命中实体时读取 (getter 方式下必须保证对象是 EntityHitResult)
    jobject entity = NULL;
    if (hit == 2) {
        entity = r.entityHitGetter
            ? env->CallObjectMethod(mop, r.entityHitGetter)
            : env->GetObjectField(mop, r.entityHitField);
        if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 104; }
    }

    LONG living = 0, alive = 0, isSelf = 0;
    if (entity) {
        living = env->IsInstanceOf(entity, r.livingClass) ? 1 : 0;
        alive  = env->CallBooleanMethod(entity, r.isAliveMethod) ? 1 : 0;
        isSelf = (player && env->IsSameObject(entity, player)) ? 1 : 0;
        if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 105; }

        // 目标类名 (如 EntityZombie / pr / bfj), 便于调试
        jobject cls = env->GetObjectClass(entity);
        jstring nm  = (jstring)env->CallObjectMethod(cls, r.classGetName);
        if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 106; }
        const char* utf = nm ? env->GetStringUTFChars(nm, NULL) : NULL;
        if (utf) {
            CopyName(g_status->targetName, sizeof(g_status->targetName), utf);
            env->ReleaseStringUTFChars(nm, utf);
        } else {
            CopyName(g_status->targetName, sizeof(g_status->targetName), NULL);
        }
        env->DeleteLocalRef(cls);
        if (nm) env->DeleteLocalRef(nm);
    } else {
        CopyName(g_status->targetName, sizeof(g_status->targetName), NULL);
    }

    // 当前手持物品是否允许攻击 (仅 1.8.9 体系有; 空手/武器=true, 食物=false)
    LONG canUseItem = 1;
    if (r.canAttackWithItem) {
        canUseItem = env->CallBooleanMethod(player, r.canAttackWithItem) ? 1 : 0;
        if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 107; }
    }

    // 目标是否可被攻击 (现代版本替代 canAttackWithItem 的检查)
    LONG attackable = 1;
    if (r.isAttackable && entity) {
        attackable = env->CallBooleanMethod(entity, r.isAttackable) ? 1 : 0;
        if (env->ExceptionCheck()) { env->ExceptionClear(); g_status->lastError = 108; }
    }

    g_status->targetLiving    = living;
    g_status->targetAlive     = alive;
    g_status->targetIsPlayer  = isSelf;
    g_status->canAttack       = (hit == 2 && living && alive && !isSelf && canUseItem && attackable) ? 1 : 0;
    g_status->tick++;

    env->PopLocalFrame(NULL);
}

// JVMTI 终极方案: 枚举所有已加载的类, 找到"真 Minecraft 类"
// (A()/getMinecraft 返回非 null 的那份 —— 无论它由哪个加载器加载,
//  规避所有双份类副本问题)
//--------------------------------------------------------------------------
// 终极方案: ClassLoader.findLoadedClass(name) 直接拿"游戏已加载的类"
// (protected native 方法, JNI 可调用; 绕开 sources/委托/transform 所有问题)
static jclass FindLoadedGameClass(JNIEnv* env, jobject loader, const char* name,
                                  jclass clsCls, jmethodID forName,
                                  const char* getterName, const char* getterSig)
{
    if (!loader) return NULL;
    jclass loaderCls = env->FindClass("java/lang/ClassLoader");
    if (!loaderCls) { env->ExceptionClear(); return NULL; }
    jmethodID flc = env->GetMethodID(loaderCls, "findLoadedClass",
                                     "(Ljava/lang/String;)Ljava/lang/Class;");
    if (!flc) { env->ExceptionClear(); return NULL; }
    jstring nm = env->NewStringUTF(name);
    if (!nm) { env->ExceptionClear(); return NULL; }
    jclass c = (jclass)env->CallObjectMethod(loader, flc, nm);
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(nm);
    if (!c) return NULL;
    // 验证: getter 返回非 null (是游戏真类, theMinecraft 已初始化)
    if (getterName) {
        jmethodID m = env->GetStaticMethodID(c, getterName, getterSig);
        if (env->ExceptionCheck()) env->ExceptionClear();
        jobject inst = m ? env->CallStaticObjectMethod(c, m) : NULL;
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (!inst) return NULL;
        env->DeleteLocalRef(inst);
    }
    return c;
}

static jclass FindRealMinecraft(JNIEnv* env, JavaVM* vm,
                                const char* clsSig,     // 如 "Lave;"
                                const char* getterName, // 如 "A" (可为 NULL)
                                const char* getterSig)  // 如 "()Lave;"
{
    jvmtiEnv* jvmti = NULL;
    if (vm->GetEnv((void**)&jvmti, JVMTI_VERSION_1_2) != JNI_OK || !jvmti) return NULL;

    jint count = 0;
    jclass* classes = NULL;
    if (jvmti->GetLoadedClasses(&count, &classes) != JVMTI_ERROR_NONE) return NULL;

    // 候选 getter: 用户指定的优先, 再加常见别名
    const char* gNames[8];
    const char* gSigs[8];
    int gN = 0;
    if (getterName) { gNames[gN] = getterName; gSigs[gN] = getterSig; gN++; }
    const char* extraN[] = { "A", "func_71410_x", "getMinecraft", "getInstance" };
    const char* extraS[] = { "()Lave;", "()Lave;",
                             "()Lnet/minecraft/client/Minecraft;",
                             "()Lnet/minecraft/client/Minecraft;" };
    for (int i = 0; i < 4 && gN < 8; ++i) {
        bool dup = false;
        for (int j = 0; j < gN; ++j) if (strcmp(gNames[j], extraN[i]) == 0) { dup = true; break; }
        if (!dup) { gNames[gN] = extraN[i]; gSigs[gN] = extraS[i]; gN++; }
    }

    jclass found = NULL;
    for (jint i = 0; i < count && !found; ++i) {
        char* sig = NULL;
        if (jvmti->GetClassSignature(classes[i], &sig, NULL) != JVMTI_ERROR_NONE) continue;
        bool match = (clsSig && sig && strcmp(sig, clsSig) == 0);
        if (!match && clsSig == NULL) match = (sig != NULL); // 不匹配类名时全扫
        if (sig) jvmti->Deallocate((unsigned char*)sig);
        if (!match) continue;

        // 方法 1: 调用 getter 返回非 null -> 真类
        for (int k = 0; k < gN && !found; ++k) {
            jmethodID m = env->GetStaticMethodID(classes[i], gNames[k], gSigs[k]);
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (!m) continue;
            jobject inst = env->CallStaticObjectMethod(classes[i], m);
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (inst) {
                env->DeleteLocalRef(inst);
                found = classes[i];
                break;
            }
        }
        // 方法 2: 静态字段 S/theMinecraft 非 null -> 真类
        if (!found) {
            const char* fNames[] = { "S", "theMinecraft" };
            for (int k = 0; k < 2 && !found; ++k) {
                char fSig[128];
                snprintf(fSig, sizeof(fSig), "L%s;", clsSig ? clsSig + 1 : "ave");
                // 去掉尾部 ';'
                size_t fl = strlen(fSig);
                if (fl > 0 && fSig[fl-1] == ';') fSig[fl-1] = 0;
                jfieldID f = env->GetStaticFieldID(classes[i], fNames[k], fSig);
                if (env->ExceptionCheck()) env->ExceptionClear();
                if (!f) continue;
                jobject v = env->GetStaticObjectField(classes[i], f);
                if (env->ExceptionCheck()) env->ExceptionClear();
                if (v) {
                    env->DeleteLocalRef(v);
                    found = classes[i];
                    break;
                }
            }
        }
    }
    jvmti->Deallocate((unsigned char*)classes);
    return found;
}

//--------------------------------------------------------------------------
// 工作线程: 等待 JVM -> 解析映射 -> 循环更新状态
//--------------------------------------------------------------------------
static DWORD WINAPI JniWorker(LPVOID)
{
    DiagLog("JniWorker start");
    char mapName[64];
    snprintf(mapName, sizeof(mapName), kMapNameFmt, (unsigned long)GetCurrentProcessId());

    g_map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                               0, sizeof(CanAttackStatus), mapName);
    if (g_map) {
        g_status = (CanAttackStatus*)MapViewOfFile(g_map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    }
    DiagLog("JniWorker map=%d", g_status ? 1 : 0);
    if (!g_status) return 0;

    memset(g_status, 0, sizeof(*g_status));
    g_status->magic   = kMagic;
    g_status->version = kVersion;
    g_status->pid     = GetCurrentProcessId();

    // UDP: 初始化 socket, 目标为本机 35785 端口
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        g_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (g_sock != INVALID_SOCKET) {
            memset(&g_dst, 0, sizeof(g_dst));
            g_dst.sin_family      = AF_INET;
            g_dst.sin_port        = htons(35785);
            g_dst.sin_addr.s_addr = inet_addr("127.0.0.1");
        }
    }

    // 等待 jvm.dll 被加载 (游戏进程启动后很快就有), 无限等待直到 g_stop
    HMODULE jvm = NULL;
    while (!g_stop) {
        jvm = GetModuleHandleA("jvm.dll");
        if (jvm) break;
        Sleep(200);
    }
    if (!jvm || g_stop) return 0; // 仅进程退出时才会走到这里

    typedef jint (JNICALL* GetCreatedVMs_t)(JavaVM**, jsize, jsize*);
    GetCreatedVMs_t getVMs = (GetCreatedVMs_t)GetProcAddress(jvm, "JNI_GetCreatedJavaVMs");
    if (!getVMs) return 0;

    JavaVM* vm = NULL;
    jsize   n  = 0;
    if (getVMs(&vm, 1, &n) != JNI_OK || n < 1 || !vm) return 0;

    JNIEnv* env = NULL;
    if (vm->AttachCurrentThread((void**)&env, NULL) != JNI_OK || !env) return 0;

    // 一次性获取 java/lang/Class.forName 的 ID, 以及游戏类加载器
    jclass  clsCls  = env->FindClass("java/lang/Class");
    jmethodID forName = clsCls ? env->GetStaticMethodID(clsCls, "forName",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;") : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();

    // 环境探测 (forge/optifine/fabric/launchwrapper)
    // 注意: 探测/找加载器阶段加了 30 秒看门狗, 防止 JVM 启动繁忙时卡死
    DWORD t0 = GetTickCount();
    CopyName(g_status->errMsg, sizeof(g_status->errMsg), "E0:detect-env");
#ifndef NO_ENV_DETECT
    DetectEnv(env, NULL, clsCls, forName,
              g_status->envName, sizeof(g_status->envName));
#endif
    CopyName(g_status->errMsg, sizeof(g_status->errMsg), "E1:detect-done");

    // 游戏类加载器: 解决 Forge/launchwrapper 双份类副本问题
    jobject launchLoader = NULL;
    jobject gameLoader = NULL;
    jobject sysLoader  = NULL;
    bool     useGameLoader = false;
    if (GetTickCount() - t0 < 30000) {
        CopyName(g_status->errMsg, sizeof(g_status->errMsg), "E2:find-loader");
        launchLoader = FindLaunchClassLoader(env, clsCls, forName);
        gameLoader = FindGameClassLoader(env, clsCls, forName);
        useGameLoader = (gameLoader != NULL);
        CopyName(g_status->errMsg, sizeof(g_status->errMsg),
                 useGameLoader ? "E3:loader-found" : "E3:loader-null");
    } else {
        CopyName(g_status->errMsg, sizeof(g_status->errMsg),
                 "E3:loader-timeout-skip");
    }
    // 系统类加载器 (app loader, -cp): 一定能拿到, 作为第二候选。
    // 注意: 它加载的是原版 jar 的类 (成员=混淆名), 可能是"双份副本"
    // (getMinecraft 返回 null), 由下方的 mcNull 切换逻辑自动换到 gameLoader。
    {
        jclass clCls2 = env->FindClass("java/lang/ClassLoader");
        jmethodID getSys = clCls2 ? env->GetStaticMethodID(clCls2, "getSystemClassLoader",
                                                           "()Ljava/lang/ClassLoader;") : NULL;
        if (getSys) {
            sysLoader = env->CallStaticObjectMethod(clCls2, getSys);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
    }
    if (useGameLoader) {
        jclass clCls = env->FindClass("java/lang/ClassLoader");
        if (!clCls) env->ExceptionClear();
        jboolean isCL = clCls ? env->IsInstanceOf(gameLoader, clCls) : JNI_FALSE;
        if (env->ExceptionCheck()) env->ExceptionClear();
        jclass lc = (isCL && gameLoader) ? env->GetObjectClass(gameLoader) : NULL;
        // 注意: getName 属于 java/lang/Class, 必须用 clsCls 取方法 ID!
        // (GetObjectClass 的返回值只是"对象实例的类", 不能用于 GetMethodID)
        jmethodID nmM = (lc && clsCls) ? env->GetMethodID(clsCls, "getName", "()Ljava/lang/String;") : NULL;
        if (env->ExceptionCheck()) env->ExceptionClear();
        jstring nm = nmM ? (jstring)env->CallObjectMethod(lc, nmM) : NULL;
        const char* utf = nm ? env->GetStringUTFChars(nm, NULL) : NULL;
        CopyName(g_status->loaderName, sizeof(g_status->loaderName),
                 utf ? utf : (gameLoader ? "(unknown)" : "(null - 使用 FindClass)"));
        if (utf) env->ReleaseStringUTFChars(nm, utf);
        if (env->ExceptionCheck()) env->ExceptionClear();
    } else {
        CopyName(g_status->loaderName, sizeof(g_status->loaderName),
                 "(null - 使用 FindClass)");
    }

    Resolved res = {};
    int      mapIdx    = 0;
    int      nullMcStreak = 0;

    while (!g_stop) {
        if (!res.ok) {
            // 尚未解析成功: 依次尝试 5 套映射, 每 500ms 重试一轮
            // (游戏类可能还在加载)
            jobject loader = useGameLoader ? gameLoader : sysLoader;
            g_status->failLog[0] = 0; // 每轮清空失败汇总
            bool ok = false;
            while (mapIdx < kMapCount && !ok) {
                CopyName(g_status->errMsg, sizeof(g_status->errMsg),
                         kAllMaps[mapIdx]->name);
                // 尝试当前加载器
                Resolved tryRes;
                bool tryOk = ResolveWith(env, *kAllMaps[mapIdx], tryRes, loader, clsCls, forName);
                if (tryOk) {
                    // 终极验证: getMinecraft() 必须返回真实例, 排除双份类副本
                    jobject inst = env->CallStaticObjectMethod(tryRes.mcClass, tryRes.getMinecraft);
                    bool hasInst = (inst != NULL);
                    if (env->ExceptionCheck()) env->ExceptionClear();
                    if (inst) env->DeleteLocalRef(inst);
                    if (hasInst) { res = tryRes; ok = true; }
                    else {
                        CopyName(g_status->errMsg, sizeof(g_status->errMsg),
                                 kAllMaps[mapIdx]->name);
                        NoteErr(kAllMaps[mapIdx]->name, "getMinecraft()=null(副本)");
                    }
                }
                // 当前加载器失败/副本时, 同轮换另一个加载器再试 (TCL 与 app loader 都覆盖)
                if (!ok && gameLoader && sysLoader && gameLoader != sysLoader) {
                    jobject loader2 = (loader == gameLoader) ? sysLoader : gameLoader;
                    Resolved tryRes2;
                    bool tryOk2 = ResolveWith(env, *kAllMaps[mapIdx], tryRes2, loader2, clsCls, forName);
                    if (tryOk2) {
                        jobject inst2 = env->CallStaticObjectMethod(tryRes2.mcClass, tryRes2.getMinecraft);
                        bool hasInst2 = (inst2 != NULL);
                        if (env->ExceptionCheck()) env->ExceptionClear();
                        if (inst2) env->DeleteLocalRef(inst2);
                        if (hasInst2) {
                            res = tryRes2;
                            ok = true;
                            useGameLoader = (loader2 == gameLoader);
                        }
                    }
                }
                if (!ok) mapIdx++;
            }
            if (ok) {
                g_status->ready = 1;
                CopyName(g_status->mappingName, sizeof(g_status->mappingName), res.name);
                // 终极修正: JVMTI 找"真 Minecraft 类" (getter 返回非 null),
                // 用它的类加载器重新解析, 彻底解决双份类副本问题
                const JniMap& mOk = *kAllMaps[mapIdx]; // mapIdx 此时指向成功的那套
#ifndef NO_REAL_FIX
                // 终极修正 A: findLoadedClass 拿游戏已加载的真类
                jclass realMc = FindLoadedGameClass(env, launchLoader, mOk.mcClass,
                                                    clsCls, forName,
                                                    mOk.getMinecraft, mOk.mcSig);
                // 终极修正 B: JVMTI 扫描 (备用; 无 agent 的 JVM 上不可用, 已默认禁用)
#endif
#ifndef NO_REAL_FIX
                if (realMc) {
                    // 真类的类加载器 = 游戏类加载器 (findLoadedClass 的 loader 也行)
                    jmethodID getLdr = env->GetMethodID(clsCls, "getClassLoader",
                                                        "()Ljava/lang/ClassLoader;");
                    if (getLdr && !launchLoader) launchLoader = env->CallObjectMethod(realMc, getLdr);
                    jobject realLoader = getLdr ? env->CallObjectMethod(realMc, getLdr) : NULL;
                    if (env->ExceptionCheck()) env->ExceptionClear();
                    Resolved resReal;
                    bool okReal = ResolveWith(env, mOk, resReal, realLoader, clsCls, forName);
                    if (okReal) {
                        res = resReal;
                        CopyName(g_status->loaderName, sizeof(g_status->loaderName),
                                 "JVMTI-real-loader");
                    }
                }
#endif // NO_REAL_FIX
                CopyName(g_status->errMsg, sizeof(g_status->errMsg), ""); // 清调试残留
            } else {
                // 永不放弃: 持续重试直到解析成功 (防止半路永久失效)
                Sleep(500);
                continue;
            }
        }
        UpdateStatus(env, res);
        // UDP 上报: 1 = 可以攻击, 0 = 不可以 (与检查同频, 每 5ms)
        SendCanAttack(g_status ? g_status->canAttack : 0);
        // 若长期拿不到主类 (双份类副本), 自动切换加载器重新解析
        if (g_status->mcNull) {
            if (++nullMcStreak > 100) { // 连续 0.5 秒拿不到 mc (每 5ms 一次)
                nullMcStreak = 0;
                if (gameLoader && sysLoader) {
                    useGameLoader = !useGameLoader; // 游戏加载器 <-> 系统加载器 切换
                } else if (gameLoader) {
                    useGameLoader = true;
                }
                res.ok = false;
                mapIdx = 0;
                CopyName(g_status->mappingName, sizeof(g_status->mappingName), NULL);
                g_status->ready = 0;
            }
        } else {
            nullMcStreak = 0;
        }
        Sleep(5); // 5ms 周期检查
    }

    // 清理 UDP
    if (g_sock != INVALID_SOCKET) { closesocket(g_sock); g_sock = INVALID_SOCKET; }
    WSACleanup();
    vm->DetachCurrentThread();
    return 0;
}

//============================================================================
// 菜单 + ESP 渲染 (OpenGL overlay)
//   - inline hook opengl32.dll 的 wglSwapBuffers
//   - 右 Shift 唤出菜单 (鼠标点击操作)
//   - ESP: 3D 立体方框 + 名字/血量标签
//   - 投影用 GL 矩阵 (摄像机位置从模型视图矩阵反推), 不解析 RenderManager
//============================================================================

#include <GL/gl.h>
#include <stdint.h>

// ---- 菜单状态 (DLL 私有全局, 跨线程: 渲染 hook 线程写, 无需与核心 worker 同步) ----
static volatile LONG    g_menuOpen    = 0;   // 菜单是否打开
static volatile LONG    g_espEnabled  = 0;   // ESP 总开关 (默认关闭)
static volatile LONG    g_espMode     = 0;   // 0=3D 立体框 1=2D 方框 (默认 3D)
static volatile LONG    g_espShowName = 1;   // 显示名字标签
static volatile LONG    g_espShowHealth = 1; // 显示血量条/数值
static volatile LONG    g_espOnlyPlayers = 0;// 仅玩家
static volatile LONG    g_espRange    = 64;  // 绘制范围 (米)
static volatile LONG    g_espRangeIdx = 3;   // 范围选项下标 (16/32/64/128/256)
static const int        kEspRangeValues[] = { 16, 32, 64, 128, 256 };

// ---- 自动连点 (AC) 状态 ----
static volatile LONG    g_acEnabled       = 0;   // AC 总开关
static volatile LONG    g_acLeft          = 1;   // 左键连点
static volatile LONG    g_acRight         = 1;   // 右键连点
static volatile LONG    g_acOnlyAttackable= 0;   // 仅当 canAttack 时左键才连点
static volatile LONG    g_acRmbMode       = 0;   // 右键模式: 0=All 1=Place(放置) 2=Use(食物/药水,受伤才用)
static volatile LONG    g_collapsed       = 0;   // 折叠位: bit0=COMBAT大区 bit1=RENDER大区 bit2=AC小节 bit3=LMB bit4=RMB bit5=ESP小节
// CPS (float, 支持一位小数, 范围 0.5-35.0)
static volatile float   g_acLmbCps        = 8.0f;
static volatile float   g_acRmbCps        = 8.0f;
static volatile LONG    g_cpsEdit         = 0;   // 0=无 1=LMB 2=RMB (输入模式)
static char             g_cpsInput[8]     = { 0 };// CPS 输入缓冲
static volatile LONG    g_sliderDrag      = -1;  // 正在拖动的滑块 (item id), -1=无

// 按键消抖 (边沿检测)
static volatile LONG g_prevShift = 0;
static volatile LONG g_prevLBtn  = 0;

// ---- 5x7 点阵字体 (ASCII 32-126, 每字符 5 列 x 7 行) ----
static const unsigned char kFont5x7[95][5] = {
    {0x00,0x00,0x00,0x00,0x00}, // ' '
    {0x00,0x00,0x5F,0x00,0x00}, // '!'
    {0x00,0x07,0x00,0x07,0x00}, // '"'
    {0x14,0x7F,0x14,0x7F,0x14}, // '#'
    {0x24,0x2A,0x7F,0x2A,0x12}, // '$'
    {0x23,0x13,0x08,0x64,0x62}, // '%'
    {0x36,0x49,0x55,0x22,0x50}, // '&'
    {0x00,0x05,0x03,0x00,0x00}, // '''
    {0x00,0x1C,0x22,0x41,0x00}, // '('
    {0x00,0x41,0x22,0x1C,0x00}, // ')'
    {0x14,0x08,0x3E,0x08,0x14}, // '*'
    {0x08,0x08,0x3E,0x08,0x08}, // '+'
    {0x00,0x50,0x30,0x00,0x00}, // ','
    {0x08,0x08,0x08,0x08,0x08}, // '-'
    {0x00,0x60,0x60,0x00,0x00}, // '.'
    {0x20,0x10,0x08,0x04,0x02}, // '/'
    {0x3E,0x51,0x49,0x45,0x3E}, // '0'
    {0x00,0x42,0x7F,0x40,0x00}, // '1'
    {0x42,0x61,0x51,0x49,0x46}, // '2'
    {0x21,0x41,0x45,0x4B,0x31}, // '3'
    {0x18,0x14,0x12,0x7F,0x10}, // '4'
    {0x27,0x45,0x45,0x45,0x39}, // '5'
    {0x3C,0x4A,0x49,0x49,0x30}, // '6'
    {0x01,0x71,0x09,0x05,0x03}, // '7'
    {0x36,0x49,0x49,0x49,0x36}, // '8'
    {0x06,0x49,0x49,0x29,0x1E}, // '9'
    {0x00,0x36,0x36,0x00,0x00}, // ':'
    {0x00,0x56,0x36,0x00,0x00}, // ';'
    {0x08,0x14,0x22,0x41,0x00}, // '<'
    {0x14,0x14,0x14,0x14,0x14}, // '='
    {0x00,0x41,0x22,0x14,0x08}, // '>'
    {0x02,0x01,0x51,0x09,0x06}, // '?'
    {0x32,0x49,0x79,0x41,0x3E}, // '@'
    {0x7E,0x11,0x11,0x11,0x7E}, // 'A'
    {0x7F,0x49,0x49,0x49,0x36}, // 'B'
    {0x3E,0x41,0x41,0x41,0x22}, // 'C'
    {0x7F,0x41,0x41,0x22,0x1C}, // 'D'
    {0x7F,0x49,0x49,0x49,0x41}, // 'E'
    {0x7F,0x09,0x09,0x09,0x01}, // 'F'
    {0x3E,0x41,0x49,0x49,0x7A}, // 'G'
    {0x7F,0x08,0x08,0x08,0x7F}, // 'H'
    {0x00,0x41,0x7F,0x41,0x00}, // 'I'
    {0x20,0x40,0x41,0x3F,0x01}, // 'J'
    {0x7F,0x08,0x14,0x22,0x41}, // 'K'
    {0x7F,0x40,0x40,0x40,0x40}, // 'L'
    {0x7F,0x02,0x0C,0x02,0x7F}, // 'M'
    {0x7F,0x04,0x08,0x10,0x7F}, // 'N'
    {0x3E,0x41,0x41,0x41,0x3E}, // 'O'
    {0x7F,0x09,0x09,0x09,0x06}, // 'P'
    {0x3E,0x41,0x51,0x21,0x5E}, // 'Q'
    {0x7F,0x09,0x19,0x29,0x46}, // 'R'
    {0x46,0x49,0x49,0x49,0x31}, // 'S'
    {0x01,0x01,0x7F,0x01,0x01}, // 'T'
    {0x3F,0x40,0x40,0x40,0x3F}, // 'U'
    {0x1F,0x20,0x40,0x20,0x1F}, // 'V'
    {0x3F,0x40,0x38,0x40,0x3F}, // 'W'
    {0x63,0x14,0x08,0x14,0x63}, // 'X'
    {0x07,0x08,0x70,0x08,0x07}, // 'Y'
    {0x61,0x51,0x49,0x45,0x43}, // 'Z'
    {0x00,0x7F,0x41,0x41,0x00}, // '['
    {0x02,0x04,0x08,0x10,0x20}, // '\'
    {0x00,0x41,0x41,0x7F,0x00}, // ']'
    {0x04,0x02,0x01,0x02,0x04}, // '^'
    {0x40,0x40,0x40,0x40,0x40}, // '_'
    {0x00,0x01,0x02,0x04,0x00}, // '`'
    {0x20,0x54,0x54,0x54,0x78}, // 'a'
    {0x7F,0x48,0x44,0x44,0x38}, // 'b'
    {0x38,0x44,0x44,0x44,0x20}, // 'c'
    {0x38,0x44,0x44,0x48,0x7F}, // 'd'
    {0x38,0x54,0x54,0x54,0x18}, // 'e'
    {0x08,0x7E,0x09,0x01,0x02}, // 'f'
    {0x0C,0x52,0x52,0x52,0x3E}, // 'g'
    {0x7F,0x08,0x04,0x04,0x78}, // 'h'
    {0x00,0x44,0x7D,0x40,0x00}, // 'i'
    {0x20,0x40,0x44,0x3D,0x00}, // 'j'
    {0x7F,0x10,0x28,0x44,0x00}, // 'k'
    {0x00,0x41,0x7F,0x40,0x00}, // 'l'
    {0x7C,0x04,0x18,0x04,0x78}, // 'm'
    {0x7C,0x08,0x04,0x04,0x78}, // 'n'
    {0x38,0x44,0x44,0x44,0x38}, // 'o'
    {0x7C,0x14,0x14,0x14,0x08}, // 'p'
    {0x08,0x14,0x14,0x18,0x7C}, // 'q'
    {0x7C,0x08,0x04,0x04,0x08}, // 'r'
    {0x48,0x54,0x54,0x54,0x20}, // 's'
    {0x04,0x3F,0x44,0x40,0x20}, // 't'
    {0x3C,0x40,0x40,0x20,0x7C}, // 'u'
    {0x1C,0x20,0x40,0x20,0x1C}, // 'v'
    {0x3C,0x40,0x30,0x40,0x3C}, // 'w'
    {0x44,0x28,0x10,0x28,0x44}, // 'x'
    {0x0C,0x50,0x50,0x50,0x3C}, // 'y'
    {0x44,0x64,0x54,0x4C,0x44}, // 'z'
    {0x00,0x08,0x36,0x41,0x00}, // '{'
    {0x00,0x00,0x7F,0x00,0x00}, // '|'
    {0x00,0x41,0x36,0x08,0x00}, // '}'
    {0x08,0x04,0x08,0x10,0x08}, // '~'
};

static int TextWidth(const char* s)
{
    int w = 0;
    for (; *s; ++s) w += 6; // 5 列 + 1 间距
    return w > 0 ? w - 1 : 0;
}

// 缩放文字宽度 (scale=2 时字号 12x14)
static int TextWidthEx(const char* s, int scale)
{
    return TextWidth(s) * scale;
}

// 带缩放的文字绘制 (点阵字体太小, 菜单用 scale=2 更清晰)
static void DrawText2DEx(int x, int y, const char* s, float r, float g, float b, int scale)
{
    if (!s) return;
    glColor3f(r, g, b);
    glBegin(GL_QUADS);
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c < 32 || c > 126) c = '?';
        const unsigned char* glyph = kFont5x7[c - 32];
        for (int row = 0; row < 7; ++row) {
            unsigned char line = glyph[row];
            for (int col = 0; col < 5; ++col) {
                if (!(line & (1 << (4 - col)))) continue;
                float px = (float)(x + col * scale), py = (float)(y + row * scale);
                glVertex2f(px, py); glVertex2f(px + scale, py);
                glVertex2f(px + scale, py + scale); glVertex2f(px, py + scale);
            }
        }
        x += 6 * scale;
    }
    glEnd();
}

static void DrawText2D(int x, int y, const char* s, float r, float g, float b)
{
    DrawText2DEx(x, y, s, r, g, b, 1);
}

static void DrawText2DCentered(int cx, int y, const char* s, float r, float g, float b)
{
    int w = TextWidth(s);
    DrawText2D(cx - w / 2, y, s, r, g, b);
}

// ---- GL 2D 基础绘制 (正交投影下) ----
static void DrawLine2D(float x0, float y0, float x1, float y1,
                       float r, float g, float b, float a, float lw)
{
    glColor4f(r, g, b, a);
    glLineWidth(lw);
    glBegin(GL_LINES);
    glVertex2f(x0, y0); glVertex2f(x1, y1);
    glEnd();
}

static void DrawRect2D(float x, float y, float w, float h,
                       float r, float g, float b, float a, float lw)
{
    DrawLine2D(x, y, x + w, y, r, g, b, a, lw);
    DrawLine2D(x + w, y, x + w, y + h, r, g, b, a, lw);
    DrawLine2D(x + w, y + h, x, y + h, r, g, b, a, lw);
    DrawLine2D(x, y + h, x, y, r, g, b, a, lw);
}

static void DrawFilledRect2D(float x, float y, float w, float h,
                             float r, float g, float b, float a)
{
    glColor4f(r, g, b, a);
    glBegin(GL_QUADS);
    glVertex2f(x, y); glVertex2f(x + w, y);
    glVertex2f(x + w, y + h); glVertex2f(x, y + h);
    glEnd();
}

// 垂直渐变矩形 (顶部色 -> 底部色)
static void DrawGradientRect(float x, float y, float w, float h,
                             float r1, float g1, float b1, float a1,
                             float r2, float g2, float b2, float a2)
{
    glBegin(GL_QUADS);
    glColor4f(r1, g1, b1, a1); glVertex2f(x, y);
    glColor4f(r2, g2, b2, a2); glVertex2f(x + w, y);
    glColor4f(r2, g2, b2, a2); glVertex2f(x + w, y + h);
    glColor4f(r1, g1, b1, a1); glVertex2f(x, y + h);
    glEnd();
}

// 复选框 (on=绿色填充+X, off=灰色空框)
static void DrawCheckBox(int x, int y, bool on)
{
    DrawRect2D((float)x, (float)y, 13.0f, 13.0f, 0.75f, 0.8f, 0.9f, 0.9f, 1.0f);
    if (on) {
        DrawFilledRect2D((float)(x + 1), (float)(y + 1), 11.0f, 11.0f,
                         0.15f, 0.85f, 0.4f, 1.0f);
        glColor3f(1.0f, 1.0f, 1.0f);
        glLineWidth(1.5f);
        glBegin(GL_LINES);
        glVertex2f((float)(x + 3), (float)(y + 3)); glVertex2f((float)(x + 10), (float)(y + 10));
        glVertex2f((float)(x + 10), (float)(y + 3)); glVertex2f((float)(x + 3), (float)(y + 10));
        glEnd();
    } else {
        DrawFilledRect2D((float)(x + 1), (float)(y + 1), 11.0f, 11.0f,
                         0.08f, 0.09f, 0.14f, 0.85f);
    }
}

// ---- 矩阵 / 投影 ----
// 从模型视图矩阵反推相机位置 (列主序: mv[12..14] 是平移)
static void GetCameraFromMv(const float mv[16], double& cx, double& cy, double& cz)
{
    cx = -mv[12]; cy = -mv[13]; cz = -mv[14];
}

// 世界坐标 -> 屏幕坐标 (返回 false 表示在相机背后)
static bool WorldToScreen(const float mv[16], const float pr[16],
                          int vw, int vh,
                          double wx, double wy, double wz,
                          double& sx, double& sy)
{
    double x = pr[0]*mv[0]*wx + pr[0]*mv[4]*wy + pr[0]*mv[8]*wz + pr[0]*mv[12] +
               pr[4]*mv[1]*wx + pr[4]*mv[5]*wy + pr[4]*mv[9]*wz + pr[4]*mv[13] +
               pr[8]*mv[2]*wx + pr[8]*mv[6]*wy + pr[8]*mv[10]*wz + pr[8]*mv[14] +
               pr[12]*mv[3]*wx + pr[12]*mv[7]*wy + pr[12]*mv[11]*wz + pr[12]*mv[15];
    double y = pr[1]*mv[0]*wx + pr[1]*mv[4]*wy + pr[1]*mv[8]*wz + pr[1]*mv[12] +
               pr[5]*mv[1]*wx + pr[5]*mv[5]*wy + pr[5]*mv[9]*wz + pr[5]*mv[13] +
               pr[9]*mv[2]*wx + pr[9]*mv[6]*wy + pr[9]*mv[10]*wz + pr[9]*mv[14] +
               pr[13]*mv[3]*wx + pr[13]*mv[7]*wy + pr[13]*mv[11]*wz + pr[13]*mv[15];
    double z = pr[2]*mv[0]*wx + pr[2]*mv[4]*wy + pr[2]*mv[8]*wz + pr[2]*mv[12] +
               pr[6]*mv[1]*wx + pr[6]*mv[5]*wy + pr[6]*mv[9]*wz + pr[6]*mv[13] +
               pr[10]*mv[2]*wx + pr[10]*mv[6]*wy + pr[10]*mv[10]*wz + pr[10]*mv[14] +
               pr[14]*mv[3]*wx + pr[14]*mv[7]*wy + pr[14]*mv[11]*wz + pr[14]*mv[15];
    double w = pr[3]*mv[0]*wx + pr[3]*mv[4]*wy + pr[3]*mv[8]*wz + pr[3]*mv[12] +
               pr[7]*mv[1]*wx + pr[7]*mv[5]*wy + pr[7]*mv[9]*wz + pr[7]*mv[13] +
               pr[11]*mv[2]*wx + pr[11]*mv[6]*wy + pr[11]*mv[10]*wz + pr[11]*mv[14] +
               pr[15]*mv[3]*wx + pr[15]*mv[7]*wy + pr[15]*mv[11]*wz + pr[15]*mv[15];
    if (w == 0.0) return false;
    double ndcX = x / w, ndcY = y / w, ndcZ = z / w;
    if (ndcZ < -1.0 || ndcZ > 1.0) return false; // 在近/远裁剪面外
    sx = (ndcX * 0.5 + 0.5) * vw;
    sy = (1.0 - (ndcY * 0.5 + 0.5)) * vh;
    return true;
}

// 设置 2D 正交投影 (保留当前矩阵压栈)
static void PushOrtho2D(int vw, int vh)
{
    glMatrixMode(GL_PROJECTION);
    glPushMatrix();
    glLoadIdentity();
    glOrtho(0, vw, vh, 0, -1, 1);
    glMatrixMode(GL_MODELVIEW);
    glPushMatrix();
    glLoadIdentity();
}

static void PopOrtho2D()
{
    glMatrixMode(GL_PROJECTION);
    glPopMatrix();
    glMatrixMode(GL_MODELVIEW);
    glPopMatrix();
}

// ---- 3D 线框绘制 (在世界坐标下, 沿用当前 MV/P 矩阵) ----
static void DrawBox3D(double minX, double minY, double minZ,
                      double maxX, double maxY, double maxZ,
                      float r, float g, float b, float a, float lw)
{
    glColor4f(r, g, b, a);
    glLineWidth(lw);
    glBegin(GL_LINES);
    // 底部
    glVertex3d(minX, minY, minZ); glVertex3d(maxX, minY, minZ);
    glVertex3d(maxX, minY, minZ); glVertex3d(maxX, minY, maxZ);
    glVertex3d(maxX, minY, maxZ); glVertex3d(minX, minY, maxZ);
    glVertex3d(minX, minY, maxZ); glVertex3d(minX, minY, minZ);
    // 顶部
    glVertex3d(minX, maxY, minZ); glVertex3d(maxX, maxY, minZ);
    glVertex3d(maxX, maxY, minZ); glVertex3d(maxX, maxY, maxZ);
    glVertex3d(maxX, maxY, maxZ); glVertex3d(minX, maxY, maxZ);
    glVertex3d(minX, maxY, maxZ); glVertex3d(minX, maxY, minZ);
    // 竖边
    glVertex3d(minX, minY, minZ); glVertex3d(minX, maxY, minZ);
    glVertex3d(maxX, minY, minZ); glVertex3d(maxX, maxY, minZ);
    glVertex3d(maxX, minY, maxZ); glVertex3d(maxX, maxY, maxZ);
    glVertex3d(minX, minY, maxZ); glVertex3d(minX, maxY, maxZ);
    glEnd();
}

// ---- inline hook wglSwapBuffers ----
// 方案: 入口改写 12 字节绝对跳转 (FF 25 00000000 + 8 字节目标地址) + "恢复法"调用原函数。
// 关键: 不能用 5 字节 jmp rel32! ASLR 下 Phantom.dll 与 opengl32.dll 的加载距离可能
//       超过 2GB (rel32 只能跳 ±2GB), 偏移溢出会写到错误地址, 第一次 swap 即崩溃
//       (真机实测: 崩溃地址每次不同, 且诊断日志无任何 render 记录 = hook 从未正确执行)。
// 调用原函数: 恢复原始 12 字节 -> 调原函数 -> 重写绝对跳转 (临界区串行化)。
typedef BOOL (WINAPI* WglSwapBuffers_t)(HDC);
static WglSwapBuffers_t g_origSwapBuffers = NULL;
static BYTE g_hookOrigBytes[16];
static bool g_hookInstalled = false;
static CRITICAL_SECTION g_swapCs;

static BOOL WINAPI MySwapBuffers(HDC hdc);

static void WriteAbsJmp(BYTE* p, void* target)
{
    p[0] = 0xFF; p[1] = 0x25;          // jmp [rip+0]
    p[2] = 0x00; p[3] = 0x00; p[4] = 0x00; p[5] = 0x00;
    memcpy(p + 6, &target, 8);
    FlushInstructionCache(GetCurrentProcess(), p, 14);
}

static void EnableHookJmp()
{
    BYTE* p = (BYTE*)g_origSwapBuffers;
    if (!p) return;
    DWORD oldProt;
    if (!VirtualProtect(p, 16, PAGE_EXECUTE_READWRITE, &oldProt)) return;
    WriteAbsJmp(p, (void*)MySwapBuffers);
    VirtualProtect(p, 16, oldProt, &oldProt);
}

static void DisableHookJmp()
{
    BYTE* p = (BYTE*)g_origSwapBuffers;
    if (!p) return;
    DWORD oldProt;
    if (!VirtualProtect(p, 16, PAGE_EXECUTE_READWRITE, &oldProt)) return;
    memcpy(p, g_hookOrigBytes, 14);
    FlushInstructionCache(GetCurrentProcess(), p, 14);
    VirtualProtect(p, 16, oldProt, &oldProt);
}

static bool InstallSwapHook()
{
    if (g_hookInstalled) return true;
    HMODULE gl = GetModuleHandleA("opengl32.dll");
    if (!gl) return false;
    FARPROC fn = GetProcAddress(gl, "wglSwapBuffers");
    if (!fn) return false;

    // 诊断: 记录 Phantom.dll 与 opengl32.dll 加载地址距离 (确认绝对跳转必要性)
    BYTE* p = (BYTE*)fn;
    HMODULE self = GetModuleHandleA("Phantom.dll");
    if (!self) self = GetModuleHandleA("PhantomNoRender.dll");
    DiagLog("hook: opengl32@%p Phantom@%p dist=%.2fGB",
            (void*)gl, (void*)self,
            self ? fabs((double)((BYTE*)gl - (BYTE*)self)) / 1073741824.0 : -1.0);

    DWORD oldProt;
    if (!VirtualProtect(p, 16, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    memcpy(g_hookOrigBytes, p, 14);
    VirtualProtect(p, 16, oldProt, &oldProt);

    InitializeCriticalSection(&g_swapCs);
    g_origSwapBuffers = (WglSwapBuffers_t)fn;
    EnableHookJmp();
    g_hookInstalled = true;
    return true;
}

static void UninstallSwapHook()
{
    if (!g_hookInstalled) return;
    DisableHookJmp();
    DeleteCriticalSection(&g_swapCs);
    g_hookInstalled = false;
}

// 调用原 wglSwapBuffers (恢复法: 恢复 12 字节 -> 调用 -> 重写绝对跳转, 临界区串行化)
static BOOL CallOriginalSwapBuffers(HDC hdc)
{
    EnterCriticalSection(&g_swapCs);
    DisableHookJmp();
    BOOL ok = g_origSwapBuffers(hdc);
    EnableHookJmp();
    LeaveCriticalSection(&g_swapCs);
    return ok;
}

// ---- LWJGL2 鼠标处理 (菜单打开时解除鼠标锁定 + 屏蔽游戏点击) ----
static jclass    g_lwjglMouseCls = NULL;    // global ref
static jmethodID g_mouseSetGrabbed = NULL;
static jmethodID g_mouseSetButtonState = NULL;
static jmethodID g_mousePoll = NULL;
static jmethodID g_mouseGetDX = NULL;
static jmethodID g_mouseGetDY = NULL;

static void ResolveLwjglMouse(JNIEnv* env, jobject loader, jclass clsCls, jmethodID forName)
{
    jclass m = LoadClass(env, "org/lwjgl/input/Mouse", loader, clsCls, forName);
    if (!m) { env->ExceptionClear(); return; }
    g_lwjglMouseCls = (jclass)env->NewGlobalRef(m);
    g_mouseSetGrabbed = env->GetStaticMethodID(m, "setGrabbed", "(Z)V");
    if (env->ExceptionCheck()) env->ExceptionClear();
    g_mouseSetButtonState = env->GetStaticMethodID(m, "setButtonState",
                                                   "(IZ)V");
    if (env->ExceptionCheck()) env->ExceptionClear();
    // poll(): 刷新鼠标状态
    g_mousePoll = env->GetStaticMethodID(m, "poll", "()V");
    if (env->ExceptionCheck()) env->ExceptionClear();
    // getDX/getDY: 读后清零的 native。菜单打开时我们先调用把它消耗掉,
    // 游戏 mouseXYChange() 再读 getDX() 时得到 0 -> 视角不动
    g_mouseGetDX = env->GetStaticMethodID(m, "getDX", "()I");
    if (env->ExceptionCheck()) env->ExceptionClear();
    g_mouseGetDY = env->GetStaticMethodID(m, "getDY", "()I");
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(m);
}

static void LwjglSetGrabbed(bool grabbed)
{
    if (!g_vm || !g_lwjglMouseCls || !g_mouseSetGrabbed) return;
    JNIEnv* env = NULL;
    if (g_vm->AttachCurrentThread((void**)&env, NULL) != JNI_OK || !env) return;
    env->CallStaticVoidMethod(g_lwjglMouseCls, g_mouseSetGrabbed,
                              grabbed ? JNI_TRUE : JNI_FALSE);
    if (env->ExceptionCheck()) env->ExceptionClear();
}

// 菜单打开时每帧调用: 把 LWJGL 鼠标事件消费掉, 屏蔽游戏视角旋转
static void LwjglConsumeInput()
{
    if (!g_vm || !g_lwjglMouseCls || !g_mousePoll) return;
    JNIEnv* env = NULL;
    if (g_vm->AttachCurrentThread((void**)&env, NULL) != JNI_OK || !env) return;
    env->CallStaticVoidMethod(g_lwjglMouseCls, g_mousePoll);
    if (env->ExceptionCheck()) env->ExceptionClear();
}

// 视角暂停核心: 消耗 LWJGL 鼠标累积 (getDX 读后清零) + 清零 MouseHelper 字段
static void FreezeMouseDelta(JNIEnv* env, const EspResolved& r)
{
    // 1. 消耗 LWJGL 累积: 游戏 mouseXYChange() 再读 getDX() 得到 0
    if (g_lwjglMouseCls && g_mouseGetDX && g_mouseGetDY) {
        env->CallStaticIntMethod(g_lwjglMouseCls, g_mouseGetDX);
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallStaticIntMethod(g_lwjglMouseCls, g_mouseGetDY);
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    // 2. 清零 MouseHelper.deltaX/deltaY 字段 (双保险)
    if (!r.mouseHelperField || !r.deltaXField || !r.deltaYField) return;
    if (env->PushLocalFrame(8) < 0) return;
    jobject mc = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
    if (env->ExceptionCheck()) env->ExceptionClear();
    jobject mh = mc ? env->GetObjectField(mc, r.mouseHelperField) : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (mh) {
        env->SetIntField(mh, r.deltaXField, 0);
        env->SetIntField(mh, r.deltaYField, 0);
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    env->PopLocalFrame(NULL);
}

static void LwjglBlockMouseButtons()
{
    if (!g_vm || !g_lwjglMouseCls || !g_mouseSetButtonState) return;
    JNIEnv* env = NULL;
    if (g_vm->AttachCurrentThread((void**)&env, NULL) != JNI_OK || !env) return;
    env->CallStaticVoidMethod(g_lwjglMouseCls, g_mouseSetButtonState, 0, JNI_FALSE);
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->CallStaticVoidMethod(g_lwjglMouseCls, g_mouseSetButtonState, 1, JNI_FALSE);
    if (env->ExceptionCheck()) env->ExceptionClear();
}

// ---- GDI 文字 → GL 纹理 (完全独立于游戏渲染状态, 中英文都支持) ----
// 之前的点阵字体和游戏 FontRenderer 在 OptiFine 的 GL 状态下都渲染异常
// (shader/Tessellator 状态污染)。这里用 Windows GDI 把文字画到位图,
// 再上传为 GL 纹理用固定管线绘制——不依赖游戏任何字体/纹理/着色器。

static bool Utf8ToWideBuf(const char* s, wchar_t* out, size_t cap)
{
    if (!s || cap == 0) return false;
    if (MultiByteToWideChar(CP_UTF8, 0, s, -1, out, (int)cap) <= 0) {
        // 非 UTF-8 时按 ASCII 处理
        size_t i = 0;
        for (; s[i] && i + 1 < cap; ++i) out[i] = (unsigned char)s[i];
        out[i] = 0;
        return i > 0;
    }
    return true;
}

// 用 GDI 渲染文字到 32 位位图, 上传为 GL 纹理。
// 文字纯白 (GL_MODULATE 下用 glColor 着色) + 黑色阴影; 黑底亮度→alpha。
// 返回纹理 id, 失败返回 0; outW/outH 输出位图尺寸 (含阴影边距)。
static GLuint GdiTextTexture(const char* text, int height, int* outW, int* outH)
{
    wchar_t wbuf[128];
    if (!Utf8ToWideBuf(text, wbuf, 128)) return 0;
    int len = (int)wcslen(wbuf);
    if (len == 0) return 0;

    HDC memDc = CreateCompatibleDC(NULL);
    if (!memDc) return 0;
    HFONT font = CreateFontW(-height, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                             L"Microsoft YaHei");
    if (!font) { DeleteDC(memDc); return 0; }
    HFONT oldFont = (HFONT)SelectObject(memDc, font);

    SIZE sz;
    GetTextExtentPoint32W(memDc, wbuf, len, &sz);
    int pad = 2;
    int w = sz.cx + pad * 2;
    int h = height + pad * 2;
    if (w <= 4 || h <= 4) {
        SelectObject(memDc, oldFont); DeleteObject(font); DeleteDC(memDc);
        return 0;
    }

    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;   // top-down (图像第一行 = 顶部)
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = NULL;
    HBITMAP bmp = CreateDIBSection(memDc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!bmp || !bits) {
        if (bmp) DeleteObject(bmp);
        SelectObject(memDc, oldFont); DeleteObject(font); DeleteDC(memDc);
        return 0;
    }
    HBITMAP oldBmp = (HBITMAP)SelectObject(memDc, bmp);

    // 黑底
    SetBkColor(memDc, RGB(0, 0, 0));
    RECT rc = { 0, 0, w, h };
    ExtTextOutW(memDc, 0, 0, ETO_OPAQUE, &rc, NULL, 0, NULL);
    // 阴影 (暗灰偏移 1px) + 主字 (纯白)
    SetBkMode(memDc, TRANSPARENT);
    SetTextColor(memDc, RGB(70, 70, 70));
    TextOutW(memDc, pad + 1, pad + 1, wbuf, len);
    SetTextColor(memDc, RGB(255, 255, 255));
    TextOutW(memDc, pad, pad, wbuf, len);

    // 灰度 → alpha: 黑底→0 透明, 白字→255 不透明; RGB 置白 (着色靠 glColor)
    unsigned char* px = (unsigned char*)bits;
    for (int i = 0; i < w * h; ++i) {
        unsigned char lum = px[i * 4 + 0];  // 32bit DIB 是 BGRA, B 当亮度
        px[i * 4 + 0] = 255; px[i * 4 + 1] = 255; px[i * 4 + 2] = 255;
        px[i * 4 + 3] = lum;
    }

    // 上传 GL 纹理 (GL 1.1 标准函数, opengl32.dll 导出)
    GLuint tex = 0;
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP);  // GL 1.1
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, bits);

    SelectObject(memDc, oldBmp);
    DeleteObject(bmp);
    SelectObject(memDc, oldFont);
    DeleteObject(font);
    DeleteDC(memDc);

    if (outW) *outW = w;
    if (outH) *outH = h;
    return tex;
}

// 用 GDI 纹理绘制文字 (正交投影下)
static void DrawTextGdi(int x, int y, const char* s, float r, float g, float b, int height)
{
    int w = 0, h = 0;
    GLuint tex = GdiTextTexture(s, height, &w, &h);
    if (!tex) return;
    glEnable(GL_TEXTURE_2D);
    glBindTexture(GL_TEXTURE_2D, tex);
    glColor4f(r, g, b, 1.0f);
    glBegin(GL_QUADS);
    glTexCoord2f(0.0f, 0.0f); glVertex2f((float)x, (float)y);
    glTexCoord2f(1.0f, 0.0f); glVertex2f((float)(x + w), (float)y);
    glTexCoord2f(1.0f, 1.0f); glVertex2f((float)(x + w), (float)(y + h));
    glTexCoord2f(0.0f, 1.0f); glVertex2f((float)x, (float)(y + h));
    glEnd();
    glDisable(GL_TEXTURE_2D);
    glDeleteTextures(1, &tex);
}

// GDI 文字宽度 (居中用)
static int GdiTextWidth(const char* s, int height)
{
    wchar_t wbuf[128];
    if (!Utf8ToWideBuf(s, wbuf, 128)) return 0;
    int len = (int)wcslen(wbuf);
    HDC dc = GetDC(NULL);
    HFONT f = CreateFontW(-height, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                          DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                          ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                          L"Microsoft YaHei");
    HFONT of = f ? (HFONT)SelectObject(dc, f) : NULL;
    SIZE sz = { 0, 0 };
    if (of) GetTextExtentPoint32W(dc, wbuf, len, &sz);
    if (of) SelectObject(dc, of);
    if (f) DeleteObject(f);
    ReleaseDC(NULL, dc);
    return sz.cx + 4;  // 含阴影边距
}

static void DrawTextGdiCentered(int cx, int y, const char* s,
                                float r, float g, float b, int height)
{
    int w = GdiTextWidth(s, height);
    DrawTextGdi(cx - w / 2, y, s, r, g, b, height);
}

// 通用文字: GDI 纹理方案 (不依赖游戏任何渲染状态, 中英文皆可)
static void DrawTextSmart(int x, int y, const char* s, float r, float g, float b)
{
    DrawTextGdi(x, y, s, r, g, b, 11);
}

// ---- 菜单: 可折叠分区树 (大区/子分区/项 均可折叠) ----
// 折叠位: g_collapsed 的 bit
#define COL_COMBAT   (1u << 0)   // COMBAT 大区
#define COL_RENDER   (1u << 1)   // RENDER 大区
#define COL_AC       (1u << 2)   // AUTO CLICK 子分区
#define COL_LMB      (1u << 3)   // LMB 子分区
#define COL_RMB      (1u << 4)   // RMB 子分区
#define COL_ESP      (1u << 5)   // ESP Options 子分区

enum NodeType { NT_HEADER, NT_TOGGLE, NT_CYCLE, NT_SLIDER };

struct MenuNode {
    int       parent;      // 父节点下标, -1=顶层
    NodeType  type;
    const char* label;
    // 状态访问
    volatile LONG* toggle;      // NT_TOGGLE 用 (0/1)
    volatile LONG* cycle;       // NT_CYCLE 用 (0..cycleMax)
    int   cycleMax;             // NT_CYCLE 用
    volatile float* slider;     // NT_SLIDER 用
    float sliderMin, sliderMax; // NT_SLIDER 用
    const char* sliderFmt;      // NT_SLIDER 显示格式 (%.1f / %.0f)
    unsigned ownFold;           // 本节点是否可折叠 (有子节点), 折叠位
};

static float g_espRangeF = 64.0f;  // Range 滑块 (与 g_espRange 同步)

// 节点表 (树形: 顺序即显示顺序, 折叠位决定可见性)
static MenuNode g_menuNodes[] = {
    { -1, NT_HEADER, "COMBAT", 0, 0, 0, 0, 0, 0, 0, COL_COMBAT },
    {  0, NT_TOGGLE, "AUTO CLICK", &g_acEnabled, 0, 0, 0, 0, 0, 0, COL_AC },
    {  1, NT_HEADER, "LMB", 0, 0, 0, 0, 0, 0, 0, COL_LMB },
    {  2, NT_TOGGLE, "LMB Enabled", &g_acLeft, 0, 0, 0, 0, 0, 0, 0 },
    {  2, NT_TOGGLE, "Only Attackable", &g_acOnlyAttackable, 0, 0, 0, 0, 0, 0, 0 },
    {  2, NT_SLIDER, "LMB CPS", 0, 0, 0, &g_acLmbCps, 0.5f, 35.0f, "%.1f", 0 },
    {  1, NT_HEADER, "RMB", 0, 0, 0, 0, 0, 0, 0, COL_RMB },
    {  6, NT_TOGGLE, "RMB Enabled", &g_acRight, 0, 0, 0, 0, 0, 0, 0 },
    {  6, NT_CYCLE, "RMB Mode", 0, &g_acRmbMode, 1, 0, 0, 0, 0, 0 },
    {  6, NT_SLIDER, "RMB CPS", 0, 0, 0, &g_acRmbCps, 0.5f, 35.0f, "%.1f", 0 },
    { -1, NT_HEADER, "RENDER", 0, 0, 0, 0, 0, 0, 0, COL_RENDER },
    { 10, NT_TOGGLE, "ESP", &g_espEnabled, 0, 0, 0, 0, 0, 0, COL_ESP },
    { 11, NT_TOGGLE, "Show Name", &g_espShowName, 0, 0, 0, 0, 0, 0, 0 },
    { 11, NT_TOGGLE, "Show Health", &g_espShowHealth, 0, 0, 0, 0, 0, 0, 0 },
    { 11, NT_TOGGLE, "Players Only", &g_espOnlyPlayers, 0, 0, 0, 0, 0, 0, 0 },
    { 11, NT_SLIDER, "Range", 0, 0, 0, (volatile float*)&g_espRangeF, 16.0f, 256.0f, "%.0f", 0 },
};
static const int kMenuNodeCount = (int)(sizeof(g_menuNodes) / sizeof(g_menuNodes[0]));

// 节点是否可见: 只检查祖先分区 (不含自身) 是否折叠。
// header 自身永远可见 (点击才能重新展开); 折叠只隐藏其子节点。
static bool NodeVisible(int idx)
{
    int cur = g_menuNodes[idx].parent;
    while (cur >= 0) {
        const MenuNode& n = g_menuNodes[cur];
        if (n.ownFold && (g_collapsed & n.ownFold)) return false;  // 祖先被折叠
        cur = n.parent;
    }
    return true;
}

// 菜单几何
static const int kMenuW       = 250;
static const int kMenuItemH   = 26;
static const int kMenuTitleH  = 30;
static const int kMenuStatusH = 40;
static int MenuVisibleCount()
{
    int c = 0;
    for (int i = 0; i < kMenuNodeCount; ++i) if (NodeVisible(i)) c++;
    return c;
}
static int MenuTotal()  { return kMenuTitleH + 2 + MenuVisibleCount() * kMenuItemH + kMenuStatusH; }
static int MenuX0(int vw){ return vw / 2 - kMenuW / 2; }
static int MenuY0(int vh){ return vh / 2 - MenuTotal() / 2; }
// 可见节点 -> 屏幕 Y (用于命中)
static int NodeScreenY(int idx, int vh)
{
    int y = MenuY0(vh) + kMenuTitleH + 2;
    for (int i = 0; i < idx; ++i) if (NodeVisible(i)) y += kMenuItemH;
    return y;
}

// 命中: 返回节点下标, -1=未命中
static int HitMenuNode(int vw, int vh, int mx, int my)
{
    int x0 = MenuX0(vw);
    for (int i = 0; i < kMenuNodeCount; ++i) {
        if (!NodeVisible(i)) continue;
        int iy = NodeScreenY(i, vh);
        if (mx >= x0 && mx < x0 + kMenuW && my >= iy && my < iy + kMenuItemH) return i;
    }
    return -1;
}

// 点击处理
static void ToggleNode(int idx)
{
    const MenuNode& n = g_menuNodes[idx];
    switch (n.type) {
    case NT_HEADER:
        g_collapsed ^= n.ownFold;   // 折叠/展开
        break;
    case NT_TOGGLE:
        if (n.toggle) InterlockedExchange(n.toggle, *n.toggle ? 0 : 1);
        break;
    case NT_CYCLE: {
        if (n.cycle) {
            int v = (int)*n.cycle + 1;
            if (v > n.cycleMax) v = 0;
            InterlockedExchange(n.cycle, v);
        }
        break;
    }
    case NT_SLIDER:
        break;
    }
}

// CPS 输入提交 (支持一位小数)
static void CommitCpsInput()
{
    float v = (float)atof(g_cpsInput);
    if (v < 0.5f) v = 0.5f;
    if (v > 35.0f) v = 35.0f;
    if (g_cpsEdit == 1) { float t = (float)((int)(v * 10.0f + 0.5f)) / 10.0f; InterlockedExchange((volatile LONG*)&g_acLmbCps, *(LONG*)&t); }
    else if (g_cpsEdit == 2) { float t = (float)((int)(v * 10.0f + 0.5f)) / 10.0f; InterlockedExchange((volatile LONG*)&g_acRmbCps, *(LONG*)&t); }
    InterlockedExchange(&g_cpsEdit, 0);
    g_cpsInput[0] = 0;
}

// 按键处理 (右 Shift 切换菜单 / Esc 关闭 / CPS 数字输入)
static void HandleKeys()
{
    // CPS 输入模式
    if (g_menuOpen && g_cpsEdit) {
        static unsigned char prevDig[10] = {0};
        static unsigned char pB = 0, pE = 0, pC = 0, pDot = 0;
        for (int d = 0; d <= 9; ++d) {
            SHORT k = GetAsyncKeyState('0' + d) & 0x8000;
            if (k && !prevDig[d]) {
                size_t n = strlen(g_cpsInput);
                if (n < 4) { g_cpsInput[n] = (char)('0' + d); g_cpsInput[n+1] = 0; }
            }
            prevDig[d] = k ? 1 : 0;
        }
        {   // 小数点
            unsigned char d = (GetAsyncKeyState(VK_OEM_PERIOD) & 0x8000) ? 1 : 0;
            if (d && !pDot) {
                size_t n = strlen(g_cpsInput);
                if (n > 0 && n < 4 && !strchr(g_cpsInput, '.'))
                    { g_cpsInput[n] = '.'; g_cpsInput[n+1] = 0; }
            }
            pDot = d;
        }
        {   // 退格
            unsigned char b = (GetAsyncKeyState(VK_BACK) & 0x8000) ? 1 : 0;
            if (b && !pB) { size_t n = strlen(g_cpsInput); if (n > 0) g_cpsInput[n-1] = 0; }
            pB = b;
        }
        {   // 回车确认
            unsigned char e = (GetAsyncKeyState(VK_RETURN) & 0x8000) ? 1 : 0;
            if (e && !pE) CommitCpsInput();
            pE = e;
        }
        {   // 取消输入
            unsigned char c = (GetAsyncKeyState(VK_ESCAPE) & 0x8000) ? 1 : 0;
            if (c && !pC) { InterlockedExchange(&g_cpsEdit, 0); g_cpsInput[0] = 0; }
            pC = c;
        }
        return;
    }

    // 菜单切换 (右 Shift 边沿)
    SHORT shift = GetAsyncKeyState(VK_RSHIFT) & 0x8000;
    if (shift && !g_prevShift) {
        int newVal = g_menuOpen ? 0 : 1;
        InterlockedExchange(&g_menuOpen, newVal);
        if (newVal) LwjglSetGrabbed(false);
        else { LwjglSetGrabbed(true); InterlockedExchange(&g_cpsEdit, 0); }
    }
    g_prevShift = shift ? 1 : 0;

    // Esc 关闭菜单
    if (g_menuOpen && (GetAsyncKeyState(VK_ESCAPE) & 0x8000)) {
        InterlockedExchange(&g_menuOpen, 0);
        InterlockedExchange(&g_cpsEdit, 0);
        LwjglSetGrabbed(true);
    }
}

// 鼠标处理 (点击 + 滑块拖动)
static void HandleMenuMouse()
{
    if (!g_menuOpen) { g_prevLBtn = 0; return; }
    POINT pt;
    if (!GetCursorPos(&pt)) { g_prevLBtn = 0; return; }
    HWND hwnd = GetForegroundWindow();
    if (!hwnd) { g_prevLBtn = 0; return; }
    ScreenToClient(hwnd, &pt);
    GLint viewport[4];
    glGetIntegerv(GL_VIEWPORT, viewport);
    int vw = viewport[2], vh = viewport[3];

    SHORT btn = GetAsyncKeyState(VK_LBUTTON) & 0x8000;
    int x0 = MenuX0(vw);

    // 滑块拖动 (按下不放移动)
    if (g_sliderDrag >= 0 && btn) {
        const MenuNode& n = g_menuNodes[g_sliderDrag];
        if (n.type == NT_SLIDER) {
            int barX0 = x0 + 46, barX1 = x0 + kMenuW - 66;
            if (barX1 > barX0) {
                double t = (double)(pt.x - barX0) / (barX1 - barX0);
                if (t < 0) t = 0; if (t > 1) t = 1;
                float v = n.sliderMin + (float)t * (n.sliderMax - n.sliderMin);
                if (n.slider == &g_acLmbCps || n.slider == &g_acRmbCps)
                    v = (float)((int)(v * 10.0f + 0.5f)) / 10.0f;
                InterlockedExchange((volatile LONG*)n.slider, *(LONG*)&v);
                if (n.slider == &g_espRangeF) InterlockedExchange(&g_espRange, (LONG)v);
            }
        }
    }

    if (btn && !g_prevLBtn) {
        int node = HitMenuNode(vw, vh, pt.x, pt.y);
        if (node >= 0) {
            const MenuNode& n = g_menuNodes[node];
            if (n.type == NT_SLIDER) {
                int numX = x0 + kMenuW - 62;
                if (pt.x >= numX) {
                    // 点数值区 -> 进入输入模式
                    if (n.slider == &g_acLmbCps) InterlockedExchange(&g_cpsEdit, 1);
                    else if (n.slider == &g_acRmbCps) InterlockedExchange(&g_cpsEdit, 2);
                    g_cpsInput[0] = 0;
                } else {
                    // 点滑块条 -> 设值 + 开始拖动
                    int barX0 = x0 + 46, barX1 = x0 + kMenuW - 66;
                    if (barX1 > barX0) {
                        double t = (double)(pt.x - barX0) / (barX1 - barX0);
                        if (t < 0) t = 0; if (t > 1) t = 1;
                        float v = n.sliderMin + (float)t * (n.sliderMax - n.sliderMin);
                        if (n.slider == &g_acLmbCps || n.slider == &g_acRmbCps)
                            v = (float)((int)(v * 10.0f + 0.5f)) / 10.0f;
                        InterlockedExchange((volatile LONG*)n.slider, *(LONG*)&v);
                        if (n.slider == &g_espRangeF) InterlockedExchange(&g_espRange, (LONG)v);
                        g_sliderDrag = node;
                    }
                }
            } else {
                ToggleNode(node);
            }
        }
    }
    if (!btn) g_sliderDrag = -1;   // 松开结束拖动
    g_prevLBtn = btn ? 1 : 0;
}

// 绘制滑块条
static void DrawSliderBar(int x, int y, float frac, bool dragging)
{
    const int w = kMenuW - 46 - 62;
    DrawFilledRect2D((float)x, (float)(y + 16), (float)w, 4.0f, 0.25f, 0.3f, 0.4f, 0.8f);
    int fill = (int)(frac * w);
    if (fill < 0) fill = 0; if (fill > w) fill = w;
    DrawFilledRect2D((float)x, (float)(y + 16), (float)fill, 4.0f, 0.15f, 0.65f, 1.0f, 1.0f);
    int knob = x + fill;
    DrawFilledRect2D((float)(knob - 2), (float)(y + 13), 4.0f, 10.0f,
                     dragging ? 1.0f : 0.8f, dragging ? 1.0f : 0.95f,
                     dragging ? 1.0f : 1.0f, 1.0f);
}

static void DrawMenu(int vw, int vh)
{
    if (!g_menuOpen) return;
    int x0 = MenuX0(vw);
    int y0 = MenuY0(vh);
    int total = MenuTotal();
    char buf[96];

    PushOrtho2D(vw, vh);

    // 阴影 + 背景 + 双层边框
    DrawFilledRect2D((float)(x0 + 3), (float)(y0 + 4), (float)kMenuW, (float)total, 0, 0, 0, 0.4f);
    DrawGradientRect((float)x0, (float)y0, (float)kMenuW, (float)total,
                     0.10f, 0.17f, 0.32f, 0.93f, 0.03f, 0.05f, 0.11f, 0.95f);
    DrawRect2D((float)x0, (float)y0, (float)kMenuW, (float)total, 0.15f, 0.62f, 1.0f, 0.9f, 1.5f);
    DrawRect2D((float)(x0 + 1), (float)(y0 + 1), (float)(kMenuW - 2), (float)(total - 2),
               0.35f, 0.5f, 0.7f, 0.35f, 1.0f);

    // 标题栏
    DrawGradientRect((float)x0, (float)y0, (float)kMenuW, (float)kMenuTitleH,
                     0.08f, 0.14f, 0.30f, 0.95f, 0.05f, 0.10f, 0.22f, 0.85f);
    DrawFilledRect2D((float)(x0 + 12), (float)(y0 + 9), 13.0f, 13.0f, 0.15f, 0.65f, 1.0f, 1.0f);
    DrawRect2D((float)(x0 + 12), (float)(y0 + 9), 13.0f, 13.0f, 0.8f, 0.95f, 1.0f, 0.8f, 1.0f);
    DrawTextSmart(x0 + 34, y0 + 10, "PHANTOM", 0.55f, 0.85f, 1.0f);
    DrawTextSmart(x0 + 60, y0 + 10, "v1.8.9", 0.75f, 0.75f, 0.75f);
    DrawFilledRect2D((float)x0, (float)(y0 + kMenuTitleH), (float)kMenuW, 1.0f,
                     0.5f, 0.75f, 1.0f, 0.30f);

    // 菜单项
    POINT pt = { -999, -999 };
    if (GetCursorPos(&pt)) {
        HWND hwnd = GetForegroundWindow();
        if (hwnd) ScreenToClient(hwnd, &pt);
    }

    for (int i = 0; i < kMenuNodeCount; ++i) {
        if (!NodeVisible(i)) continue;
        const MenuNode& n = g_menuNodes[i];
        int iy = NodeScreenY(i, vh);
        bool hover = (pt.x >= x0 && pt.x < x0 + kMenuW && pt.y >= iy && pt.y < iy + kMenuItemH);

        if (hover)
            DrawGradientRect((float)x0, (float)iy, (float)kMenuW, (float)kMenuItemH,
                             0.16f, 0.38f, 0.62f, 0.40f, 0.05f, 0.14f, 0.30f, 0.15f);

        // 缩进 (子节点)
        int depth = 0;
        int p = n.parent;
        while (p >= 0) { depth++; p = g_menuNodes[p].parent; }
        int lx = x0 + 14 + depth * 14;

        switch (n.type) {
        case NT_HEADER: {
            // 分区标题: 折叠箭头 + 标题
            bool collapsed = (n.ownFold && (g_collapsed & n.ownFold));
            DrawFilledRect2D((float)x0, (float)iy, (float)kMenuW, (float)kMenuItemH,
                             0.06f, 0.12f, 0.22f, 0.7f);
            DrawTextSmart(lx, iy + 7, collapsed ? "[+]" : "[-]", 0.6f, 0.8f, 1.0f);
            DrawTextSmart(lx + 22, iy + 7, n.label, 0.45f, 0.8f, 1.0f);
            break;
        }
        case NT_TOGGLE: {
            DrawCheckBox(lx, iy + 6, n.toggle && *n.toggle);
            DrawTextSmart(lx + 20, iy + 6, n.label, 1.0f, 1.0f, 1.0f);
            break;
        }
        case NT_CYCLE: {
            DrawTextSmart(lx, iy + 6, n.label, 1.0f, 1.0f, 1.0f);
            const char* modeTxt = "?";
            if (n.cycle) {
                int v = (int)*n.cycle;
                if (n.cycleMax == 1) modeTxt = (v == 0) ? "ALL" : "BLOCK";
            }
            DrawTextSmart(x0 + kMenuW - 44, iy + 6, modeTxt, 0.25f, 0.9f, 1.0f);
            break;
        }
        case NT_SLIDER: {
            DrawTextSmart(lx, iy + 6, n.label, 1.0f, 1.0f, 1.0f);
            float v = n.slider ? *n.slider : 0;
            float frac = (n.sliderMax > n.sliderMin)
                ? (v - n.sliderMin) / (n.sliderMax - n.sliderMin) : 0;
            DrawSliderBar(x0 + 46, iy, frac, g_sliderDrag == i);
            // 数值 (输入模式高亮)
            if (g_cpsEdit == 1 && n.slider == &g_acLmbCps ||
                g_cpsEdit == 2 && n.slider == &g_acRmbCps) {
                snprintf(buf, sizeof(buf), "%s_", g_cpsInput[0] ? g_cpsInput : "");
                DrawTextSmart(x0 + kMenuW - 44, iy + 6, buf, 1.0f, 0.9f, 0.3f);
            } else {
                snprintf(buf, sizeof(buf), n.sliderFmt, v);
                DrawTextSmart(x0 + kMenuW - 44, iy + 6, buf, 0.25f, 0.9f, 1.0f);
            }
            break;
        }
        }
    }

    // 状态栏
    int sy = y0 + kMenuTitleH + 2 + MenuVisibleCount() * kMenuItemH;
    DrawFilledRect2D((float)x0, (float)sy, (float)kMenuW, 1.0f, 0.5f, 0.75f, 1.0f, 0.25f);
    snprintf(buf, sizeof(buf), "Ent: %ld   Map: %s",
             g_espStatus ? (LONG)g_espStatus->entityCount : 0,
             g_status && g_status->mappingName[0] ? g_status->mappingName : "?");
    DrawTextSmart(x0 + 12, sy + 5, buf, 0.65f, 0.72f, 0.80f);
    DrawTextSmart(x0 + 12, sy + 16, "[RSHIFT] Toggle", 0.45f, 0.55f, 0.65f);
    DrawTextSmart(x0 + 88, sy + 16, "[ESC] Close", 0.45f, 0.55f, 0.65f);

    PopOrtho2D();
}

// ---- ESP 相机 ----
// wglSwapBuffers 触发时游戏已把矩阵切成 GUI 正交投影, 3D 世界矩阵已丢失。
// 这里从玩家 (thePlayer) 的位置/朝向/FOV 重建相机矩阵 (lookAt + perspective),
// 与游戏渲染逻辑一致 (yaw=0 面向 +Z 南, pitch 向上为正, 单位米)。
struct EspCamera {
    float mv[16], pr[16];
    double x, y, z;        // 相机/眼睛位置
    double fx, fy, fz;     // 视线方向 (归一化)
    bool   ok;
};

static const double kPi = 3.14159265358979323846;
static EspCamera BuildEspCamera(JNIEnv* env, const EspResolved& r, int vw, int vh); // 前向声明

// ---- ESP 渲染缓存 (JNI 结果暂存, 渲染线程只读, 不碰 JNI) ----
// 崩溃根因: OptiFine 多线程渲染下, 渲染线程做 JNI 调用 (GC safepoint/重入) 会
// 与 GL 状态互相干扰。改为 worker 线程用 JNI 收集数据, 渲染线程只做纯 GL 绘制。
static EspCamera        g_cacheCam;
static EspEntity        g_cacheEnts[MAX_ESP_ENTITIES];
static volatile LONG    g_cacheCount = 0;
static volatile LONG    g_cacheValid = 0;   // 1 = 缓存可用
static volatile LONG    g_cacheSeq   = 0;   // 单调递增, 渲染线程据此检测更新

// worker 线程每帧(约100ms)调用: 用 JNI 收集实体 + 重建相机, 写入缓存
static void RefreshEspCache(JNIEnv* env, const EspResolved& r, int vw, int vh)
{
    if (!r.ok) return;
    EspCamera cam = BuildEspCamera(env, r, vw, vh);
    int n = 0;
    if (cam.ok) {
        n = CollectEntities(env, r, g_cacheEnts, MAX_ESP_ENTITIES,
                            cam.x, cam.y, cam.z, 256.0, false, NULL);
    }
    // 缓存写入用双缓冲 seq: 渲染线程读到奇数 seq 表示正在更新 (可选跳过);
    // 这里简单处理: 直接写, 渲染线程每次完整读一份即可 (volatile 原子性足够,
    // 最坏情况渲染一帧数据略微不一致, 无害)。
    if (cam.ok && n >= 0) {
        g_cacheCam = cam;
        InterlockedExchange(&g_cacheCount, n);
        InterlockedExchange(&g_cacheValid, cam.ok ? 1 : 0);
        InterlockedIncrement(&g_cacheSeq);
    }
}

//============================================================================
// 自动连点 (AC)
//  - 按住 LMB/RMB 时按 CPS 速率触发 Minecraft.clickMouse()/rightClickMouse()
//  - "仅攻击可攻击目标" 时: 左键只有在 canAttack 为真才触发
//  - 用 keyBind.pressed=false 抑制游戏原生按住攻击 (让 CPS 主导)
//  - 右键: 重置 rightClickDelayTimer 绕过放置节流
// 所有 JNI 调用都发生在 worker 线程
//============================================================================
static DWORD            g_acLastL = 0, g_acLastR = 0;

// 判断手持物品类型 (供右键 Use/Place 模式):
//   return: 0=其他 1=放置物(方块) 2=食物/药水(可食用/可饮用)
static volatile LONG g_heldItemDiag = 0;
static int GetHeldItemKind(JNIEnv* env, const EspResolved& r)
{
    if (!r.inventoryField || !r.getCurrentItemMethod || !r.getItemMethod) return 0;
    if (env->PushLocalFrame(16) < 0) return 0;
    jobject mc = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
    if (env->ExceptionCheck()) env->ExceptionClear();
    jobject player = mc ? env->GetObjectField(mc, r.thePlayerField) : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();
    jobject inv = player ? env->GetObjectField(player, r.inventoryField) : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();
    jobject stack = inv ? env->CallObjectMethod(inv, r.getCurrentItemMethod) : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();
    int kind = 0;
    if (stack) {
        jobject item = env->CallObjectMethod(stack, r.getItemMethod);
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (item) {
            if (r.itemFoodClass && env->IsInstanceOf(item, r.itemFoodClass)) kind = 2;
            else if (r.itemPotionClass && env->IsInstanceOf(item, r.itemPotionClass)) kind = 2;
            else if (r.itemBlockClass && env->IsInstanceOf(item, r.itemBlockClass)) kind = 1;
            env->DeleteLocalRef(item);
        }
        env->DeleteLocalRef(stack);
    }
    if (inv) env->DeleteLocalRef(inv);
    if (player) env->DeleteLocalRef(player);
    if (mc) env->DeleteLocalRef(mc);
    env->PopLocalFrame(NULL);
    // 诊断 (前 15 次): 每次按键触发时打印手持物品判定
    if (InterlockedIncrement(&g_heldItemDiag) <= 15) {
        DiagLog("helditem: inv=%p curr=%p getItem=%p player=%p stack=%p kind=%d",
                (void*)r.inventoryField, (void*)r.getCurrentItemMethod,
                (void*)r.getItemMethod, (void*)player, (void*)stack, kind);
    }
    return kind;
}

static void RunAutoClicker(JNIEnv* env, const EspResolved& r)
{
    if (!r.clickMouseMethod || !r.rightClickMouseMethod) return;

    SHORT lDown = GetAsyncKeyState(VK_LBUTTON) & 0x8000;
    SHORT rDown = GetAsyncKeyState(VK_RBUTTON) & 0x8000;

    // 手持物品类型 (BLOCK 模式判断用; 只在右键按下时算一次, 抑制与触发共用)
    int heldKind = 0;
    if (g_acRight && rDown && (int)g_acRmbMode == 1)
        heldKind = GetHeldItemKind(env, r);

    // 抑制游戏原生按住 (置 keyBind.pressed=false) —— 只在真正连点的场景:
    //   左键: AC 左键启用时 (防止原生每 tick 攻击与 CPS 叠加)
    //   右键: ALL 模式持续抑制; BLOCK 模式仅手持方块时抑制 (放置是单次操作)
    //   其余场景 (如 BLOCK 手持非方块) 完全不抑制 -> 游戏长按功能 (吃食物/拉弓) 正常
    if (g_acLeft && r.keyBindAttackObj && r.keyBindPressedField)
        env->SetBooleanField(r.keyBindAttackObj, r.keyBindPressedField, JNI_FALSE);
    if (g_acRight && r.keyBindUseItemObj && r.keyBindPressedField) {
        bool rmbSuppress = ((int)g_acRmbMode != 1) || (heldKind == 1);
        if (rmbSuppress)
            env->SetBooleanField(r.keyBindUseItemObj, r.keyBindPressedField, JNI_FALSE);
    }

    DWORD now = GetTickCount();

    // 左键 (独立 CPS)
    float lCps = g_acLmbCps;
    if (lCps < 0.5f) lCps = 0.5f; if (lCps > 35.0f) lCps = 35.0f;
    DWORD lInterval = (DWORD)(1000.0 / lCps);
    bool lFire = (lDown && g_acLeft &&
                  (!g_acOnlyAttackable || (g_status && g_status->canAttack)) &&
                  now - g_acLastL >= lInterval);

    // 右键 (独立 CPS + 模式判断)
    float rCps = g_acRmbCps;
    if (rCps < 0.5f) rCps = 0.5f; if (rCps > 35.0f) rCps = 35.0f;
    DWORD rInterval = (DWORD)(1000.0 / rCps);
    bool rFire = (rDown && g_acRight && now - g_acLastR >= rInterval);
    if (rFire && (int)g_acRmbMode == 1)   // BLOCK: 仅手持方块时连点
        rFire = (heldKind == 1);

    if (!lFire && !rFire) return;

    if (env->PushLocalFrame(8) < 0) return;
    jobject mc = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
    if (env->ExceptionCheck()) env->ExceptionClear();

    if (lFire && mc) {
        env->CallVoidMethod(mc, r.clickMouseMethod);   // 实例方法, 传 mc 实例
        if (env->ExceptionCheck()) env->ExceptionClear();
        g_acLastL = now;
    }
    if (rFire && mc) {
        env->CallVoidMethod(mc, r.rightClickMouseMethod);
        if (env->ExceptionCheck()) env->ExceptionClear();
        // 重置放置节流 (rightClickDelayTimer), 否则右键连点被游戏限制
        if (r.rightClickDelayTimerField) {
            env->SetIntField(mc, r.rightClickDelayTimerField, 0);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        g_acLastR = now;
    }
    if (mc) env->DeleteLocalRef(mc);
    env->PopLocalFrame(NULL);
}

static EspCamera BuildEspCamera(JNIEnv* env, const EspResolved& r, int vw, int vh)
{
    EspCamera c = {};
    c.ok = false;
    if (!r.yawField || !r.pitchField || !r.getEyeHeightMethod || !r.thePlayerField) return c;
    if (env->PushLocalFrame(8) < 0) return c;

    jobject mc = env->CallStaticObjectMethod(r.mcClass, r.getMinecraft);
    if (env->ExceptionCheck()) env->ExceptionClear();
    jobject p = (mc && r.thePlayerField) ? env->GetObjectField(mc, r.thePlayerField) : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (!p) { env->PopLocalFrame(NULL); return c; }

    double px = env->GetDoubleField(p, r.posXField);
    double py = env->GetDoubleField(p, r.posYField);
    double pz = env->GetDoubleField(p, r.posZField);
    float yaw = env->GetFloatField(p, r.yawField);
    float pitch = env->GetFloatField(p, r.pitchField);
    float eye = env->CallFloatMethod(p, r.getEyeHeightMethod);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (eye <= 0.0f) eye = 1.62f; // 兜底

    // FOV (游戏设置, 默认 70)
    float fov = 70.0f;
    if (r.gameSettingsField && r.fovField) {
        jobject gs = env->GetObjectField(mc, r.gameSettingsField);
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (gs) {
            fov = env->GetFloatField(gs, r.fovField);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
    }
    if (fov < 30.0f || fov > 160.0f) fov = 70.0f;
    env->PopLocalFrame(NULL);

    c.x = px; c.y = py + eye; c.z = pz;

    double yawR   = yaw * kPi / 180.0;
    double pitchR = pitch * kPi / 180.0;
    // 视线方向 (MC 约定: yaw=0 朝 +Z, yaw 顺时针增大)
    double fx = -sin(yawR) * cos(pitchR);
    double fy = -sin(pitchR);
    double fz =  cos(yawR) * cos(pitchR);
    c.fx = fx; c.fy = fy; c.fz = fz;

    // lookAt 视图矩阵 (列主序)
    double upx = 0.0, upy = 1.0, upz = 0.0;
    // right = normalize(f × up)
    double rx = fy*upz - fz*upy, ry = fz*upx - fx*upz, rz = fx*upy - fy*upx;
    double rl = sqrt(rx*rx + ry*ry + rz*rz);
    if (rl < 1e-9) { rx = 1; ry = 0; rz = 0; } else { rx/=rl; ry/=rl; rz/=rl; }
    // u = right × f
    double ux = ry*fz - rz*fy, uy = rz*fx - rx*fz, uz = rx*fy - ry*fx;

    float* M = c.mv;
    M[0]=(float)rx;  M[1]=(float)ux;  M[2]=(float)-fx;  M[3]=0;
    M[4]=(float)ry;  M[5]=(float)uy;  M[6]=(float)-fy;  M[7]=0;
    M[8]=(float)rz;  M[9]=(float)uz;  M[10]=(float)-fz; M[11]=0;
    M[12]=(float)-(rx*c.x+ry*c.y+rz*c.z);
    M[13]=(float)-(ux*c.x+uy*c.y+uz*c.z);
    M[14]=(float) (fx*c.x+fy*c.y+fz*c.z);
    M[15]=1;

    // perspective 投影矩阵
    double nearP = 0.05, farP = 512.0;
    double f = 1.0 / tan((fov/2.0) * kPi / 180.0);
    double aspect = (double)vw / (double)vh;
    float* P = c.pr;
    P[0]=(float)(f/aspect); P[1]=0; P[2]=0; P[3]=0;
    P[4]=0; P[5]=(float)f;  P[6]=0; P[7]=0;
    P[8]=0; P[9]=0; P[10]=(float)((farP+nearP)/(nearP-farP)); P[11]=-1;
    P[12]=0; P[13]=0; P[14]=(float)((2*farP*nearP)/(nearP-farP)); P[15]=0;

    c.ok = true;
    return c;
}

// ---- ESP 渲染 ----
// 纯 GL 绘制, 数据来自 worker 线程填充的缓存 (g_cache*), 本线程不做任何 JNI 调用
static void RenderEsp(int vw, int vh)
{
    if (!g_espResReady || !g_espEnabled || !g_cacheValid) return;

    EspCamera cam = g_cacheCam;
    LONG count = (LONG)g_cacheCount;
    if (!cam.ok || count <= 0) return;
    RenderDiag("esp: draw %ld ents", count);

    double range = (double)(LONG)g_espRange;
    const float* mv = cam.mv;
    const float* pr = cam.pr;
    double camX = cam.x, camY = cam.y, camZ = cam.z;

    for (LONG i = 0; i < count; ++i) {
        const EspEntity& e = g_cacheEnts[i];
        // 范围过滤
        double dx = e.x - camX, dy = e.y - camY, dz = e.z - camZ;
        double dist = sqrt(dx*dx + dy*dy + dz*dz);
        if (dist > range) continue;
        // 存活过滤 (dead 实体不画)
        if (!e.alive) continue;
        // 仅玩家过滤
        if (g_espOnlyPlayers && !e.isPlayer) continue;
        // 排除玩家自己
        if (e.isSelf) continue;
        // 背后过滤 (视角方向上的投影距离)
        double hx = e.x - camX, hy = (e.y + e.height*0.5) - camY, hz = e.z - camZ;
        if (hx*cam.fx + hy*cam.fy + hz*cam.fz <= 0.5) continue;

        double minX = e.x - e.width / 2.0, maxX = e.x + e.width / 2.0;
        double minY = e.y, maxY = e.y + e.height;
        double minZ = e.z - e.width / 2.0, maxZ = e.z + e.width / 2.0;

        // 颜色: 玩家=红, 其他活物=黄
        float cr = e.isPlayer ? 1.0f : 1.0f;
        float cg = e.isPlayer ? 0.2f : 0.9f;
        float cb = e.isPlayer ? 0.2f : 0.2f;

        if (g_espMode == 0) {
            // 3D 立体框: 备份当前矩阵 -> 载入自建相机矩阵 -> 画线框 -> 恢复
            // (不用 glPushMatrix: swap 时游戏矩阵栈可能接近满, push 可能溢出)
            float savePr[16], saveMv[16];
            glGetFloatv(GL_PROJECTION_MATRIX, savePr);
            glGetFloatv(GL_MODELVIEW_MATRIX, saveMv);
            glMatrixMode(GL_PROJECTION);
            glLoadMatrixf(pr);
            glMatrixMode(GL_MODELVIEW);
            glLoadMatrixf(mv);
            DrawBox3D(minX, minY, minZ, maxX, maxY, maxZ, cr, cg, cb, 1.0f, 1.5f);
            glMatrixMode(GL_PROJECTION);
            glLoadMatrixf(savePr);
            glMatrixMode(GL_MODELVIEW);
            glLoadMatrixf(saveMv);
        } else {
            // 2D 方框: 投影 8 个角点到屏幕, 取包围盒
            const double corners[8][3] = {
                { minX, minY, minZ }, { maxX, minY, minZ },
                { maxX, minY, maxZ }, { minX, minY, maxZ },
                { minX, maxY, minZ }, { maxX, maxY, minZ },
                { maxX, maxY, maxZ }, { minX, maxY, maxZ },
            };
            bool any = false;
            double bx0 = 1e9, by0 = 1e9, bx1 = -1e9, by1 = -1e9;
            for (int k = 0; k < 8; ++k) {
                double sx, sy;
                if (WorldToScreen(mv, pr, vw, vh, corners[k][0], corners[k][1], corners[k][2], sx, sy)) {
                    any = true;
                    if (sx < bx0) bx0 = sx; if (sx > bx1) bx1 = sx;
                    if (sy < by0) by0 = sy; if (sy > by1) by1 = sy;
                }
            }
            if (any) {
                PushOrtho2D(vw, vh);
                DrawRect2D((float)bx0, (float)by0, (float)(bx1 - bx0), (float)(by1 - by0),
                           cr, cg, cb, 1.0f, 1.5f);
                PopOrtho2D();
            }
        }

        // 头顶投影 (标签)
        double headX, headY;
        if (WorldToScreen(mv, pr, vw, vh, e.x, e.y + e.height + 0.2, e.z, headX, headY)) {
            // 标签: 名字
            if (g_espShowName && e.name[0]) {
                PushOrtho2D(vw, vh);
                DrawTextGdiCentered((int)headX, (int)headY - 12, e.name, cr, cg, cb, 10);
                PopOrtho2D();
            }
            // 标签: 血量
            if (g_espShowHealth && e.maxHealth > 0.0f) {
                char hp[64];
                snprintf(hp, sizeof(hp), "%.0f/%.0f", e.health, e.maxHealth);
                PushOrtho2D(vw, vh);
                DrawTextGdiCentered((int)headX, (int)headY + (g_espShowName && e.name[0] ? 4 : 0),
                                    hp, 1.0f, 0.6f, 0.2f, 10);
                PopOrtho2D();
            }
        }
    }
}

// ---- 渲染限量诊断 (前 N 次写文件, 防刷爆) ----
static volatile LONG g_renderDiagCount = 0;
static void RenderDiag(const char* fmt, ...)
{
    if (InterlockedIncrement(&g_renderDiagCount) > 40) return;
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    DiagLog("render: %s", msg);
}

// ---- 渲染总入口 (MySwapBuffers 内调用, 游戏渲染线程) ----
// 纯 GL 绘制 + Win32 输入, 不做任何 JNI 调用 (JNI 全在 worker 线程,
// 按键/LWJGL 处理也在 worker 线程每 20ms 轮询)

// GL 2.0+ 函数由显卡驱动提供, 需 wglGetProcAddress 动态获取。
// 必须在【有 GL 上下文】的线程解析 (渲染线程 = Client thread, 有上下文)。
static void* (WINAPI* g_wglGetProcAddressFn)(const char*) = NULL;
static void  (WINAPI* g_glUseProgramFn)(unsigned int) = NULL;
static bool  g_glFnResolved = false;

static void ResolveGlUseProgram()
{
    if (g_glFnResolved) return;
    HMODULE gl = GetModuleHandleA("opengl32.dll");
    if (gl) g_wglGetProcAddressFn =
        (void* (WINAPI*)(const char*))GetProcAddress(gl, "wglGetProcAddress");
    if (g_wglGetProcAddressFn) {
        g_glUseProgramFn = (void (WINAPI*)(unsigned int))
            g_wglGetProcAddressFn("glUseProgram");
    }
    g_glFnResolved = true;
}

static void RenderOverlay()
{
    if (!g_menuOpen && !(g_espEnabled && g_espResReady)) return;
    HGLRC ctx = wglGetCurrentContext();
    if (!ctx) return;

    // 关键: OptiFine 在 swap 时可能绑定着 shader program。
    // 1.8.9 的 FontRenderer/Tessellator 与我们的 glBegin 都是固定管线,
    // shader 绑定时顶点数据会被 shader 处理 -> 字形"缺失"/颜色错乱。
    // 必须在有 GL 上下文的本线程解析并切回固定管线。
    ResolveGlUseProgram();
    if (g_glUseProgramFn) g_glUseProgramFn(0);

    GLint viewport[4];
    glGetIntegerv(GL_VIEWPORT, viewport);
    int vw = viewport[2], vh = viewport[3];
    if (vw <= 0 || vh <= 0) return;

    RenderDiag("enter menu=%d esp=%d", (LONG)g_menuOpen, (LONG)g_espEnabled);

    glPushAttrib(GL_ALL_ATTRIB_BITS);
    glDisable(GL_DEPTH_TEST);
    glDisable(GL_LIGHTING);
    glDisable(GL_CULL_FACE);
    glDisable(GL_TEXTURE_2D);
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthMask(GL_FALSE);

    // 鼠标点击 (Win32, 无 JNI; 菜单打开时)
    if (g_menuOpen) {
        HandleMenuMouse();
    } else {
        g_prevLBtn = 0;
    }

    if (g_espEnabled) RenderEsp(vw, vh);
    DrawMenu(vw, vh);

    glDepthMask(GL_TRUE);
    glPopAttrib();
}

// ---- 渲染开关: 二分定位崩溃用 ----
//   - 运行时: 环境变量 PHANTOM_NO_RENDER=1 时 hook 后不渲染
//   - 编译时: -DPHANTOM_NO_RENDER_BUILD 强制 no-render (测试专用 DLL)
static volatile LONG g_noRender = 0;
static void InitNoRenderFlag()
{
#ifdef PHANTOM_NO_RENDER_BUILD
    g_noRender = 1;
    DiagLog("no-render build mode ON");
#else
    char buf[4] = { 0 };
    if (GetEnvironmentVariableA("PHANTOM_NO_RENDER", buf, sizeof(buf)) > 0) {
        if (buf[0] == '1') { g_noRender = 1; DiagLog("no-render mode ON"); }
    }
#endif
}

static BOOL WINAPI MySwapBuffers(HDC hdc)
{
    // 渲染路径禁止任何文件 I/O/日志 (每帧写盘会拉大时序窗口, 且无必要)
    if (!g_noRender) {
        RenderOverlay();
    }
    if (g_espStatus) InterlockedIncrement(&g_espStatus->hookCalls);
    return CallOriginalSwapBuffers(hdc);
}

// ---- ESP 共享内存 + 数据链路验证 (假客户端/外部程序可读) ----
static void InitEspSharedMemory()
{
    char name[64];
    snprintf(name, sizeof(name), kEspMapNameFmt, (unsigned long)GetCurrentProcessId());
    g_espMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                  0, sizeof(EspStatus), name);
    if (g_espMap) {
        g_espStatus = (EspStatus*)MapViewOfFile(g_espMap, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    }
    if (!g_espStatus) return;
    memset(g_espStatus, 0, sizeof(*g_espStatus));
    g_espStatus->magic   = kEspMagic;
    g_espStatus->version = 2;
    g_espStatus->pid     = GetCurrentProcessId();
}

// ---- GlRenderWorker: JVM attach -> 解析 ESP -> 装 hook -> 主循环 ----
static DWORD WINAPI GlRenderWorker(LPVOID)
{
    InitNoRenderFlag();
    InitEspSharedMemory();
    DiagLog("GlRenderWorker start, espMap=%d", g_espStatus ? 1 : 0);

    // 等 jvm.dll
    HMODULE jvm = NULL;
    while (!g_stop) {
        jvm = GetModuleHandleA("jvm.dll");
        if (jvm) break;
        Sleep(200);
    }
    if (!jvm || g_stop) return 0;

    typedef jint (JNICALL* GetCreatedVMs_t)(JavaVM**, jsize, jsize*);
    GetCreatedVMs_t getVMs = (GetCreatedVMs_t)GetProcAddress(jvm, "JNI_GetCreatedJavaVMs");
    if (!getVMs) return 0;

    JavaVM* vm = NULL;
    jsize n = 0;
    if (getVMs(&vm, 1, &n) != JNI_OK || n < 1 || !vm) return 0;
    g_vm = vm;
    DiagLog("GlRenderWorker vm ok");

    JNIEnv* env = NULL;
    if (vm->AttachCurrentThread((void**)&env, NULL) != JNI_OK || !env) return 0;
    DiagLog("GlRenderWorker attach ok");

    jclass clsCls = env->FindClass("java/lang/Class");
    jmethodID forName = clsCls ? env->GetStaticMethodID(clsCls, "forName",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;") : NULL;
    if (env->ExceptionCheck()) env->ExceptionClear();

    // 找游戏类加载器 (复用核心 worker 的策略)
    DiagLog("GlRenderWorker find-loader start");
    jobject gameLoader = FindGameClassLoader(env, clsCls, forName);
    DiagLog("GlRenderWorker loader=%p", (void*)gameLoader);
    jobject sysLoader = NULL;
    {
        jclass clCls2 = env->FindClass("java/lang/ClassLoader");
        jmethodID getSys = clCls2 ? env->GetStaticMethodID(clCls2, "getSystemClassLoader",
                                                           "()Ljava/lang/ClassLoader;") : NULL;
        if (getSys) {
            sysLoader = env->CallStaticObjectMethod(clCls2, getSys);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
    }
    jobject loader = gameLoader ? gameLoader : sysLoader;

    // LWJGL 鼠标 (菜单用)
    ResolveLwjglMouse(env, loader, clsCls, forName);

    // 等待核心 worker 确定命中的映射 (mappingName), 最多 15 秒
    DWORD tWait = GetTickCount();
    const char* mapName = NULL;
    while (!g_stop && GetTickCount() - tWait < 15000) {
        if (g_status && g_status->ready && g_status->mappingName[0]) {
            mapName = g_status->mappingName;
            break;
        }
        Sleep(100);
    }

    int mapIdx = -1;
    if (mapName) {
        for (int i = 0; i < kMapCount; ++i) {
            if (strcmp(kAllMaps[i]->name, mapName) == 0) { mapIdx = i; break; }
        }
    }
    if (mapIdx < 0) {
        if (g_espStatus) CopyName(g_espStatus->errMsg, sizeof(g_espStatus->errMsg),
                                  "esp:no-map");
        vm->DetachCurrentThread();
        return 0;
    }

    // 该映射支持 ESP 吗?
    const EspMap& em = kEspMaps[mapIdx];
    if (em.theWorld == NULL) {
        if (g_espStatus) CopyName(g_espStatus->errMsg, sizeof(g_espStatus->errMsg),
                                  "esp:not-189");
        vm->DetachCurrentThread();
        return 0;
    }

    // 解析 ESP
    DiagLog("GlRenderWorker ResolveEsp map=%s", mapName);
    EspResolved res;
    if (ResolveEsp(env, loader, clsCls, forName, *kAllMaps[mapIdx], em, res)) {
        GlobalRefEsp(env, res);
        g_espRes = res;
        InterlockedExchange(&g_espResReady, 1);
        DiagLog("GlRenderWorker esp OK");
        if (g_espStatus) {
            g_espStatus->espReady = 1;
            g_espStatus->espEnabled = g_espEnabled;
        }
    } else {
        if (g_espStatus) {
            g_espStatus->espReady = 0;
            if (g_espStatus->errMsg[0] == 0)
                CopyName(g_espStatus->errMsg, sizeof(g_espStatus->errMsg), "esp:fail");
        }
    }

    if (gameLoader) env->DeleteLocalRef(gameLoader);
    if (sysLoader)  env->DeleteLocalRef(sysLoader);

    // 主循环: 装 hook + JNI 数据收集 (实体/相机) + 按键/LWJGL 处理。
    // 所有 JNI 调用都在这个线程 (渲染线程只做纯 GL + Win32 输入)。
    DWORD tLastData = 0, tLastHook = 0, tLastBeat = 0;
    int  beatCount = 0;
    while (!g_stop) {
        DWORD now = GetTickCount();
        // 尝试装 hook (opengl32 可能稍后加载; hook 装在导出函数上, 无线程限制)
        if (!g_hookInstalled && now - tLastHook > 1000) {
            tLastHook = now;
            if (InstallSwapHook()) {
                if (g_espStatus) g_espStatus->hookInstalled = 1;
                DiagLog("GlRenderWorker hook installed");
            }
        }
        // 按键 + LWJGL 鼠标 (每 16ms 轮询; JNI 调用留在本线程)
        HandleKeys();
        if (g_menuOpen) {
            LwjglSetGrabbed(false);   // 菜单开着持续解锁 (防游戏重新 grab)
            LwjglBlockMouseButtons();
            LwjglConsumeInput();      // 消费本帧鼠标事件, 防视角乱转
            FreezeMouseDelta(env, g_espRes);   // 清零 deltaX/deltaY, 视角彻底暂停
        }
        // 自动连点 (AC): 按住左右键按 CPS 连点, JNI 调用留在本线程
        if (g_acEnabled && !g_menuOpen) {
            RunAutoClicker(env, g_espRes);
        }
        // 数据链路验证 + ESP 渲染缓存刷新 (每 50ms -> 20Hz, 比 100ms 更跟手)
        if (g_espResReady && now - tLastData > 50) {
            tLastData = now;
            // 视口尺寸 (渲染线程不传 JNI, worker 用共享的屏幕尺寸近似)
            GLint vp[4] = { 0, 0, 854, 480 };
            HGLRC ctx = wglGetCurrentContext();
            if (ctx) glGetIntegerv(GL_VIEWPORT, vp);
            RefreshEspCache(env, g_espRes, vp[2], vp[3]);
            if (g_espStatus) {
                g_espStatus->entityCount = (LONG)g_cacheCount;
                g_espStatus->livingCount = (LONG)g_cacheCount;
                if (g_cacheCount > 0) {
                    CopyName(g_espStatus->firstEntityName,
                             sizeof(g_espStatus->firstEntityName),
                             g_cacheEnts[0].name);
                    g_espStatus->firstEntityX = g_cacheEnts[0].x;
                    g_espStatus->firstEntityY = g_cacheEnts[0].y;
                    g_espStatus->firstEntityZ = g_cacheEnts[0].z;
                }
            }
            if (beatCount < 10) {
                DiagLog("worker refresh cnt=%ld", (LONG)g_cacheCount);
                beatCount++;
            }
        }
        // 心跳 (每 1 秒, 限 20 条, 确认 worker 活着)
        if (now - tLastBeat > 1000) {
            tLastBeat = now;
            if (beatCount < 20) {
                DiagLog("worker beat hook=%d stop=%d",
                        (LONG)g_hookInstalled, (LONG)g_stop);
                beatCount++;
            }
        }
        Sleep(20);
    }

    // 清理
    UninstallSwapHook();
    if (g_lwjglMouseCls) { env->DeleteGlobalRef(g_lwjglMouseCls); g_lwjglMouseCls = NULL; }
    vm->DetachCurrentThread();
    return 0;
}

//--------------------------------------------------------------------------
// 导出函数
//--------------------------------------------------------------------------
extern "C" {

__declspec(dllexport) BOOL WINAPI CanAttackNow(void)
{
    return (g_status && g_status->ready) ? (BOOL)g_status->canAttack : FALSE;
}

__declspec(dllexport) BOOL WINAPI IsJniReady(void)
{
    return g_status ? (BOOL)g_status->ready : FALSE;
}

__declspec(dllexport) BOOL WINAPI GetCanAttackStatus(CanAttackStatus* out)
{
    if (!out || !g_status) return FALSE;
    *out = *g_status;
    return TRUE;
}

} // extern "C"

//--------------------------------------------------------------------------
// DLL 入口
//--------------------------------------------------------------------------
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        SetUnhandledExceptionFilter(CrashFilter);   // 崩溃时写定位日志
        DiagLog("DllMain attach");
        {   // 防重复注入: 若共享内存已存在且 worker 健康 (ready 或 tick>0),
            // 说明已有实例在运行, 不再启动新 worker。
            // 若旧 worker 疑似卡死 (ready=0 且 tick=0), 允许新 worker 接管。
            char mapName[64];
            snprintf(mapName, sizeof(mapName), kMapNameFmt, (unsigned long)GetCurrentProcessId());
            HANDLE existing = OpenFileMappingA(FILE_MAP_READ, FALSE, mapName);
            if (existing) {
                CanAttackStatus* st = (CanAttackStatus*)MapViewOfFile(existing, FILE_MAP_READ, 0, 0, 0);
                bool healthy = st && (st->ready || st->tick > 0);
                if (st) UnmapViewOfFile(st);
                CloseHandle(existing);
                if (healthy) { DiagLog("DllMain dup-inject skip"); return TRUE; }
                // 卡死/未初始化 -> 继续创建新 worker 接管
            }
        }

        HANDLE t = CreateThread(NULL, 0, JniWorker, NULL, 0, NULL);
        if (t) CloseHandle(t);

        // 菜单/ESP 渲染 worker (与核心 worker 并行, 互不依赖)
        HANDLE t2 = CreateThread(NULL, 0, GlRenderWorker, NULL, 0, NULL);
        if (t2) CloseHandle(t2);
    }
    else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_stop, 1);
        // 等待 GlRenderWorker 卸载 inline hook 后再释放资源 (最多 3 秒)
        DWORD tWait = GetTickCount();
        while (g_hookInstalled && GetTickCount() - tWait < 3000) Sleep(20);
        Sleep(100);
        UninstallSwapHook();
        if (g_sock != INVALID_SOCKET) { closesocket(g_sock); g_sock = INVALID_SOCKET; }
        WSACleanup();
        if (g_status) { UnmapViewOfFile(g_status); g_status = NULL; }
        if (g_map)    { CloseHandle(g_map);    g_map    = NULL; }
        if (g_espStatus) { UnmapViewOfFile(g_espStatus); g_espStatus = NULL; }
        if (g_espMap)    { CloseHandle(g_espMap);    g_espMap    = NULL; }
    }
    return TRUE;
}
