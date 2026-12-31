package com.lanlink.app.media

import com.lanlink.app.protocol.AdaptiveTiers
import com.lanlink.app.protocol.WireCodec

/** 与 Rust `crates/media/src/health.rs` 一致的弱网判定与恢复确认门控状态机。 */
object HealthSpec {
    const val STARTUP_GRACE_MS = 3000L
    const val DEGRADE_HOLD_MS = 2000L
    const val DEGRADE_COOLDOWN_MS = 5000L
    const val RECOVERY_HOLD_MS = 8000L
    const val LOSS_DEGRADE = 0.03
    const val LOSS_SEVERE = 0.08
    const val RTT_DEGRADE_MS = 80
    const val JITTER_DEGRADE_MS = 30
    const val FREEZE_DEGRADE = 2
    const val BWE_LOW_FACTOR = 0.75
    const val RECOVERY_BWE_FACTOR = 1.35
}

enum class HealthState { Starting, Normal, Degraded, AwaitUserConfirm, UserDeclined, Restoring }

data class HealthMetrics(
    val bweBps: Long = 0,
    val lossRatio: Double = 0.0,
    val rttMs: Int = 0,
    val jitterMs: Int = 0,
    val encodeMs: Double = 0.0,
    val freezeCount: Int = 0,
    val renderedFps: Int = 0,
    val decodeMs: Int = 0,
)

data class RecoveryPromptData(
    val promptId: Int,
    val preferredLevel: Int,
    val activeLevel: Int,
    val stableSeconds: Int,
    val bweBps: Long,
    val lossRatio: Double,
    val rttMs: Int,
) {
    fun toJson(): org.json.JSONObject = org.json.JSONObject().apply {
        put("prompt_id", promptId)
        put("preferred_level", preferredLevel)
        put("active_level", activeLevel)
        put("stable_seconds", stableSeconds)
        put("bwe_bps", bweBps)
        put("loss_ratio", lossRatio)
        put("rtt_ms", rttMs)
    }
}

sealed class HealthAction {
    data object None : HealthAction()
    data class Downgrade(val from: Int, val to: Int, val reason: String) : HealthAction()
    data class EmitRecoveryPrompt(val prompt: RecoveryPromptData) : HealthAction()
    data class Restore(val from: Int, val to: Int) : HealthAction()
    data object SuggestChannelSwitch : HealthAction()
}

class NetworkHealthMonitor(preferredLevel: Int) {
    var state: HealthState = HealthState.Starting
        private set
    var preferredLevel: Int = preferredLevel.coerceIn(0, AdaptiveTiers.TIERS.last().level)
        private set
    var activeLevel: Int = preferredLevel
        private set

    private var startedMs: Long? = null
    private var badSinceMs: Long? = null
    private var goodSinceMs: Long? = null
    private var lastDegradeMs: Long? = null
    private var promptId = 0
    private var declinedCycle = false

    fun setPreferredLevel(level: Int): Boolean {
        if (state != HealthState.Normal) return false
        preferredLevel = level.coerceIn(0, AdaptiveTiers.TIERS.last().level)
        activeLevel = preferredLevel
        return true
    }

    private fun badReasons(m: HealthMetrics): List<String> {
        val tier = AdaptiveTiers.TIERS[activeLevel]
        val reasons = mutableListOf<String>()
        if (m.bweBps > 0 && m.bweBps.toDouble() < tier.minBps * HealthSpec.BWE_LOW_FACTOR) reasons.add("bwe")
        if (m.lossRatio > HealthSpec.LOSS_DEGRADE) reasons.add("loss")
        if (m.rttMs > HealthSpec.RTT_DEGRADE_MS || m.jitterMs > HealthSpec.JITTER_DEGRADE_MS) reasons.add("rtt_jitter")
        if (m.freezeCount >= HealthSpec.FREEZE_DEGRADE) reasons.add("freeze")
        if (m.renderedFps > 0 && m.renderedFps < tier.fps * 0.7) reasons.add("fps")
        val budget = 1000.0 / tier.fps
        if (m.encodeMs > budget * 1.5) reasons.add("encode")
        return reasons
    }

    private fun isSevere(m: HealthMetrics): Boolean =
        m.lossRatio > HealthSpec.LOSS_SEVERE || m.freezeCount >= 3

    private fun isStableForPreferred(m: HealthMetrics): Boolean {
        val pref = AdaptiveTiers.TIERS[preferredLevel]
        return m.lossRatio < 0.005 && m.rttMs < 50 && m.jitterMs < 15 &&
            m.freezeCount == 0 &&
            m.bweBps >= (pref.minBps * HealthSpec.RECOVERY_BWE_FACTOR).toLong() &&
            m.renderedFps >= (pref.fps * 0.9).toInt() &&
            m.encodeMs < (1000.0 / pref.fps) * 0.8
    }

    @Synchronized
    fun update(m: HealthMetrics, nowMs: Long): HealthAction {
        val start = startedMs ?: nowMs.also { startedMs = it }
        if (nowMs - start < HealthSpec.STARTUP_GRACE_MS) {
            state = HealthState.Starting
            return HealthAction.None
        }
        if (state == HealthState.Starting) state = HealthState.Normal
        if (state == HealthState.AwaitUserConfirm || state == HealthState.Restoring) return HealthAction.None

        val reasons = badReasons(m)
        val severe = isSevere(m)
        val degraded = activeLevel < preferredLevel
        val inCooldown = lastDegradeMs?.let { nowMs - it < HealthSpec.DEGRADE_COOLDOWN_MS } ?: false

        if ((reasons.size >= 2 || severe) && !inCooldown && activeLevel > 0) {
            if (badSinceMs == null) badSinceMs = nowMs
            if (nowMs - (badSinceMs ?: nowMs) >= HealthSpec.DEGRADE_HOLD_MS) {
                badSinceMs = null
                goodSinceMs = null
                val from = activeLevel
                activeLevel--
                state = HealthState.Degraded
                lastDegradeMs = nowMs
                declinedCycle = false
                return HealthAction.Downgrade(from, activeLevel, reasons.joinToString("+"))
            }
        } else {
            badSinceMs = null
        }
        if (severe && inCooldown && state == HealthState.Degraded) return HealthAction.SuggestChannelSwitch

        if (degraded && !declinedCycle && isStableForPreferred(m)) {
            if (goodSinceMs == null) goodSinceMs = nowMs
            val stable = nowMs - (goodSinceMs ?: nowMs)
            if (stable >= HealthSpec.RECOVERY_HOLD_MS) {
                goodSinceMs = null
                state = HealthState.AwaitUserConfirm
                promptId++
                return HealthAction.EmitRecoveryPrompt(
                    RecoveryPromptData(promptId, preferredLevel, activeLevel,
                        (stable / 1000).toInt(), m.bweBps, m.lossRatio, m.rttMs)
                )
            }
        } else {
            goodSinceMs = null
        }
        return HealthAction.None
    }

    /** 仅当用户明确确认且 promptId 匹配时恢复原分辨率/刷新率。 */
    @Synchronized
    fun onUserDecision(promptId: Int, accept: Boolean): HealthAction {
        if (state != HealthState.AwaitUserConfirm || promptId != this.promptId) return HealthAction.None
        if (!accept) {
            state = HealthState.UserDeclined
            declinedCycle = true
            return HealthAction.None
        }
        state = HealthState.Restoring
        return HealthAction.Restore(activeLevel, preferredLevel)
    }

    fun completeRestore() {
        if (state == HealthState.Restoring) {
            activeLevel = preferredLevel
            state = HealthState.Normal
            goodSinceMs = null
            badSinceMs = null
            lastDegradeMs = System.currentTimeMillis()
        }
    }

    fun manualRestore(): HealthAction {
        if (activeLevel == preferredLevel) return HealthAction.None
        state = HealthState.Restoring
        return HealthAction.Restore(activeLevel, preferredLevel)
    }

    fun currentTier() = AdaptiveTiers.TIERS[activeLevel]
    fun preferredTier() = AdaptiveTiers.TIERS[preferredLevel]

    companion object {
        fun fromFeedback(fb: MediaFeedback, encodeMs: Double): HealthMetrics = HealthMetrics(
            bweBps = fb.bweBps, lossRatio = fb.lossRatio, rttMs = fb.rttMs,
            jitterMs = fb.jitterMs, encodeMs = encodeMs, freezeCount = fb.freezeCount,
            renderedFps = fb.renderedFps, decodeMs = fb.decodeMs,
        )
    }
}
