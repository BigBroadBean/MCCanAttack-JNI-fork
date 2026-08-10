// 测试用假客户端 (MCP 命名结构)
package net.minecraft.entity;

public class Entity {
    // ESP 相关字段 (真实 1.8.9 MCP 名)
    public double posX, posY, posZ;
    public float width = 0.6f;
    public float height = 1.8f;
    public boolean isDead;
    public float rotationYaw, rotationPitch;   // 相机投影用

    public String getName() {
        return "Entity";
    }

    public float getEyeHeight() {               // 相机投影用
        return 1.62f;
    }

    public boolean canAttackWithItem() {
        return true;
    }
    public boolean isEntityAlive() {
        return !isDead;
    }
}
