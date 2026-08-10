// 端到端测试: 模拟 "Minecraft 1.8.9" 窗口 + MCP 命名类结构
// 运行: java -cp out TestMC   (窗口标题为 "Minecraft 1.8.9")
import javax.swing.JFrame;
import net.minecraft.client.Minecraft;
import net.minecraft.client.entity.EntityPlayerSP;
import net.minecraft.client.multiplayer.WorldClient;
import net.minecraft.entity.Entity;
import net.minecraft.entity.EntityLivingBase;
import net.minecraft.entity.monster.EntityZombie;
import net.minecraft.entity.player.EntityPlayer;
import net.minecraft.util.MovingObjectPosition;
import net.minecraft.util.MovingObjectPosition.MovingObjectType;

public class TestMC {
    public static void main(String[] args) throws Exception {
        Minecraft mc = Minecraft.getMinecraft();
        mc.thePlayer = new EntityPlayerSP();
        mc.thePlayer.posX = 0.0; mc.thePlayer.posY = 64.0; mc.thePlayer.posZ = 0.0;

        // ESP 世界: 填几个实体 (不同距离/存活状态/类型)
        WorldClient world = new WorldClient();
        mc.theWorld = world;

        EntityPlayer otherPlayer = new EntityPlayer();
        otherPlayer.posX = 5.0; otherPlayer.posY = 64.0; otherPlayer.posZ = 0.0;
        otherPlayer.width = 0.6f; otherPlayer.height = 1.8f;
        otherPlayer.health = 15.0f; otherPlayer.maxHealth = 20.0f;

        EntityZombie zombie = new EntityZombie();
        zombie.posX = 10.0; zombie.posY = 64.0; zombie.posZ = 3.0;
        zombie.width = 0.6f; zombie.height = 1.95f;
        zombie.health = 8.0f; zombie.maxHealth = 20.0f;

        EntityZombie deadZombie = new EntityZombie();
        deadZombie.posX = 20.0; deadZombie.posY = 64.0; deadZombie.posZ = 0.0;
        deadZombie.isDead = true;   // 存活=false, 应被 ESP 过滤

        world.loadedEntityList.add(mc.thePlayer);
        world.loadedEntityList.add(otherPlayer);
        world.loadedEntityList.add(zombie);
        world.loadedEntityList.add(deadZombie);

        JFrame frame = new JFrame("Minecraft 1.8.9");
        frame.setSize(400, 300);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setVisible(true);

        System.out.println("test: 阶段1 未瞄准 (canAttack 应为 0) 3 秒...");
        Thread.sleep(3000);

        mc.objectMouseOver = new MovingObjectPosition(zombie, MovingObjectType.ENTITY);
        System.out.println("test: 阶段2 瞄准僵尸 (canAttack 应为 1) 10 秒...");
        Thread.sleep(10000);

        mc.objectMouseOver = null;
        System.out.println("test: 阶段3 取消瞄准 (canAttack 应为 0) 3 秒...");
        Thread.sleep(3000);

        System.out.println("test: 保持运行 5 分钟 (供注入/ESP 验证)...");
        Thread.sleep(300000);
        System.out.println("test: 结束");
        System.exit(0);
    }
}
