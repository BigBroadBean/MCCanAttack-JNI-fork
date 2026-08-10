// 端到端测试: 模拟原版 1.8.9 (混淆运行时) 的 "Minecraft 1.8.9" 窗口
import javax.swing.JFrame;

public class TestMC189V {
    public static void main(String[] args) throws Exception {
        ave mc = ave.A();
        mc.h = new bew();
        mc.h.s = 0.0; mc.h.t = 64.0; mc.h.u = 0.0;   // 玩家坐标
        mc.t = new avh();                              // gameSettings

        // ESP 世界 (混淆名 bdb/adm/f)
        bdb world = new bdb();
        mc.f = world;

        wn otherPlayer = new wn();
        otherPlayer.s = 5.0; otherPlayer.t = 64.0; otherPlayer.u = 0.0;
        otherPlayer.J = 0.6f; otherPlayer.K = 1.8f;

        pr zombie = new pr();
        zombie.s = 10.0; zombie.t = 64.0; zombie.u = 3.0;
        zombie.J = 0.6f; zombie.K = 1.95f;

        pr deadZombie = new pr();
        deadZombie.s = 20.0; deadZombie.t = 64.0; deadZombie.u = 0.0;
        deadZombie.I = true;   // isDead = true, 应被 ESP 过滤

        world.f.add(mc.h);
        world.f.add(otherPlayer);
        world.f.add(zombie);
        world.f.add(deadZombie);

        JFrame frame = new JFrame("Minecraft 1.8.9");
        frame.setSize(400, 300);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setVisible(true);

        System.out.println("test(vanilla189): 阶段1 未瞄准 (canAttack 应为 0) 3 秒...");
        Thread.sleep(3000);

        mc.s = new auh(new pr());
        System.out.println("test(vanilla189): 阶段2 瞄准生物 (canAttack 应为 1) 10 秒...");
        Thread.sleep(10000);

        mc.s = null;
        System.out.println("test(vanilla189): 阶段3 取消瞄准 (canAttack 应为 0) 3 秒...");
        Thread.sleep(3000);

        System.out.println("test(vanilla189): 保持运行 5 分钟 (供注入/ESP 验证)...");
        Thread.sleep(300000);

        System.out.println("test(vanilla189): 结束");
        System.exit(0);
    }
}
