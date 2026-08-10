// 测试用假客户端 (MCP 命名结构)
package net.minecraft.entity;

public class EntityLivingBase extends Entity {
    // ESP 相关 (真实 1.8.9 MCP 名)
    public float health = 20.0f;
    public float maxHealth = 20.0f;

    public float getHealth() {
        return health;
    }
    public float getMaxHealth() {
        return maxHealth;
    }
}
