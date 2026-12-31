package com.lanlink.app.media

/** 与 Rust `crates/media/src/switch.rs` 一致的主备通道热备切换（Make-before-break）。 */
object SwitchSpec {
    const val DEFAULT_OVERLAP_MS = 200L
    const val FALLBACK_OVERLAP_MS = 100L
    const val CHANNEL_SWITCH_COOLDOWN_MS = 8000L
}

enum class SwitchState { Primary, DualSend, Cooldown }

sealed class SwitchAction {
    data object None : SwitchAction()
    data class SendPrimary(val index: Int) : SwitchAction()
    data class SendBoth(val primary: Int, val standby: Int, val keyframe: Boolean) : SwitchAction()
    data class CloseOld(val index: Int) : SwitchAction()
}

class ChannelSwitcher {
    var state: SwitchState = SwitchState.Primary
        private set
    var activeIndex: Int = 0
        private set
    var epoch: Int = 0
        private set
    var switchCount: Long = 0
        private set
    var standbyReady: Boolean = false
        private set
    val isDualSend: Boolean get() = state == SwitchState.DualSend
    val standbyIndex: Int get() = 1 - activeIndex

    private var overlapMs = SwitchSpec.DEFAULT_OVERLAP_MS
    private var switchStartedMs: Long? = null
    private var lastSwitchMs: Long? = null
    private var primaryBadSinceMs: Long? = null

    fun markStandbyReady() { standbyReady = true }

    fun reportLoss(activeLoss: Double, standbyLoss: Double, nowMs: Long): Boolean {
        if (activeLoss > 0.05 && standbyLoss < 0.01) {
            if (primaryBadSinceMs == null) primaryBadSinceMs = nowMs
            if (nowMs - (primaryBadSinceMs ?: nowMs) >= 2000L) {
                primaryBadSinceMs = null
                return startSwitch(nowMs, SwitchSpec.DEFAULT_OVERLAP_MS)
            }
        } else {
            primaryBadSinceMs = null
        }
        return false
    }

    fun startSwitch(nowMs: Long, overlapMs: Long = SwitchSpec.DEFAULT_OVERLAP_MS): Boolean {
        if (!standbyReady || state == SwitchState.DualSend) return false
        if (lastSwitchMs != null && nowMs - (lastSwitchMs ?: nowMs) < SwitchSpec.CHANNEL_SWITCH_COOLDOWN_MS) {
            return false
        }
        state = SwitchState.DualSend
        this.overlapMs = overlapMs.coerceAtLeast(SwitchSpec.FALLBACK_OVERLAP_MS)
        switchStartedMs = nowMs
        return true
    }

    fun tick(nowMs: Long): SwitchAction = when (state) {
        SwitchState.Primary -> SwitchAction.SendPrimary(activeIndex)
        SwitchState.DualSend -> {
            val start = switchStartedMs ?: nowMs
            val old = activeIndex
            if (nowMs - start >= overlapMs) {
                activeIndex = 1 - activeIndex
                state = SwitchState.Cooldown
                switchStartedMs = null
                lastSwitchMs = nowMs
                epoch++
                switchCount++
                SwitchAction.CloseOld(old)
            } else {
                SwitchAction.SendBoth(old, 1 - old, true)
            }
        }
        SwitchState.Cooldown -> {
            if (lastSwitchMs != null && nowMs - (lastSwitchMs ?: nowMs) >= SwitchSpec.CHANNEL_SWITCH_COOLDOWN_MS) {
                state = SwitchState.Primary
            }
            SwitchAction.SendPrimary(activeIndex)
        }
    }

    companion object {
        fun shouldRender(key: Triple<Long, Int, Int>, seen: MutableList<Triple<Long, Int, Int>>): Boolean {
            if (seen.contains(key)) return false
            seen.add(key)
            if (seen.size > 256) seen.removeAt(0)
            return true
        }
    }
}
