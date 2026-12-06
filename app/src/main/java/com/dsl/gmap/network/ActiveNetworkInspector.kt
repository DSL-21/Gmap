package com.dsl.gmap.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.net.Inet4Address

data class ActiveNetworkSnapshot(
    val connectionType: String,
    val interfaceName: String?,
    val addresses: List<String>,
    val gateway: String?,
    val dnsServers: List<String>,
    /** Wi-Fi/Ethernet network selected for LAN discovery, never cellular or VPN. */
    val discoveryNetwork: Network? = null,
    /** IPv4 address/prefix on the selected LAN interface. */
    val localIpv4Cidr: String? = null
) {
    val canDiscoverLocalNetwork: Boolean
        get() = discoveryNetwork != null && localIpv4Cidr != null
}

object ActiveNetworkInspector {
    fun inspect(context: Context): ActiveNetworkSnapshot {
        val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val active = manager.activeNetwork
        val activeCapabilities = active?.let(manager::getNetworkCapabilities)
        val activeProperties = active?.let(manager::getLinkProperties)

        // The default route may be a VPN or mobile network even while Wi-Fi is connected.
        // Prefer a real Wi-Fi/Ethernet transport for local subnet discovery.
        val lan = manager.allNetworks.mapNotNull { candidate ->
            val capabilities = manager.getNetworkCapabilities(candidate) ?: return@mapNotNull null
            val isWifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            val isEthernet = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            if (!isWifi && !isEthernet) return@mapNotNull null
            val properties = manager.getLinkProperties(candidate) ?: return@mapNotNull null
            val ipv4 = properties.linkAddresses.firstOrNull { link ->
                val address = link.address
                address is Inet4Address &&
                    !address.isLoopbackAddress &&
                    !address.isLinkLocalAddress &&
                    !address.isAnyLocalAddress
            } ?: return@mapNotNull null
            Triple(candidate, properties, ipv4)
        }.sortedBy { candidate ->
            val caps = manager.getNetworkCapabilities(candidate.first)
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) 0 else 1
        }.firstOrNull()

        val selectedNetwork = lan?.first ?: active
        val properties = lan?.second ?: activeProperties
        val capabilities = selectedNetwork?.let(manager::getNetworkCapabilities)
        val connectionType = when {
            capabilities == null -> "Disconnected"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "Bluetooth"
            else -> "Other"
        }

        val addresses = properties?.linkAddresses
            ?.filterNot { it.address.isLoopbackAddress || it.address.isAnyLocalAddress }
            ?.map { "${it.address.hostAddress}/${it.prefixLength}" }
            .orEmpty()
        val gateway = properties?.routes
            ?.firstOrNull { it.isDefaultRoute }
            ?.gateway?.hostAddress
        val dnsServers = properties?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()

        return ActiveNetworkSnapshot(
            connectionType = connectionType,
            interfaceName = properties?.interfaceName,
            addresses = addresses,
            gateway = gateway,
            dnsServers = dnsServers,
            discoveryNetwork = lan?.first,
            localIpv4Cidr = lan?.third?.let { "${it.address.hostAddress}/${it.prefixLength}" }
        )
    }
}
