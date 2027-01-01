package com.lanlink.app.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import com.lanlink.app.protocol.DeviceInfo

/**
 * Android NSD 封装，与 Windows Rust 端 mDNS TXT 记录格式完全对应。
 * 服务类型：_lanlink._udp.local.
 */
class NsdDiscovery(
    context: Context,
    private val onDevice: (DeviceInfo) -> Unit,
    private val onError: (String) -> Unit = {},
) {
    private val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private var discovering = false
    private val resolveListener = object : NsdManager.ResolveListener {
        override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
            onError("解析服务失败 (code=$errorCode)")
        }

        override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
            val txt = serviceInfo.attributes?.mapValues { (_, v) ->
                String(v ?: ByteArray(0), Charsets.UTF_8)
            } ?: emptyMap()
            val host = serviceInfo.host ?: return
            val hostName = host.hostName ?: host.hostAddress ?: return
            val device = DeviceInfo.fromTxt(txt, hostName, serviceInfo.port) ?: return
            val ips: List<String> = listOfNotNull(host.hostAddress)
            onDevice(device.copy(ips = ips))
        }
    }

    private val discoverListener = object : NsdManager.DiscoveryListener {
        override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
            discovering = false
            onError("启动发现失败 (code=$errorCode)")
        }

        override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
            discovering = false
            onError("停止发现失败 (code=$errorCode)")
        }

        override fun onDiscoveryStarted(serviceType: String) {
            discovering = true
        }

        override fun onDiscoveryStopped(serviceType: String) {
            discovering = false
        }

        override fun onServiceFound(serviceInfo: NsdServiceInfo) {
            if (serviceInfo.serviceType.contains(SERVICE_TYPE, ignoreCase = true)) {
                try {
                    nsd.resolveService(serviceInfo, resolveListener)
                } catch (_: Exception) {
                    // 并发 resolve 冲突等异常不应导致进程崩溃
                }
            }
        }

        override fun onServiceLost(serviceInfo: NsdServiceInfo) {
            onError("设备离线: ${serviceInfo.serviceName}")
        }
    }

    fun start() {
        if (discovering) return
        try {
            nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discoverListener)
        } catch (e: Exception) {
            discovering = false
            onError("启动局域网发现失败: ${e.message}")
        }
    }

    fun stop() {
        if (!discovering) return
        runCatching { nsd.stopServiceDiscovery(discoverListener) }
        discovering = false
    }

    companion object {
        // Android NSD 使用不带 .local. 的标准服务类型，系统会自动补全 .local. 后缀
        const val SERVICE_TYPE = "_lanlink._udp."
    }
}
