using System.Net.NetworkInformation;
using NetSentinel.WindowsAgent.Network;

namespace NetSentinel.WindowsAgent.Tests;

/// <summary>
/// Capture eligibility is a safety boundary: the Agent must never advertise a
/// filter driver, virtual switch, or pseudo-interface as a Suricata source,
/// even though Windows reports those entries as operational.
/// </summary>
public sealed class NetworkInterfaceClassificationTests
{
    [Theory]
    [InlineData(
        "Test Wi-Fi",
        "Test Wireless Adapter",
        NetworkInterfaceType.Wireless80211,
        "02:00:00:00:00:01")]
    [InlineData(
        "Ethernet",
        "Test Ethernet Adapter",
        NetworkInterfaceType.Ethernet,
        "02:00:00:00:00:02")]
    public void Real_up_adapters_are_capture_capable(
        string name,
        string description,
        NetworkInterfaceType type,
        string mac)
    {
        Assert.True(
            NetworkInterfaceManager.IsCaptureCapable(
                name,
                description,
                type,
                isUp: true,
                mac));
    }

    [Theory]
    [InlineData(
        "Local Area Connection* 10-Npcap Packet Driver (NPCAP)-0000",
        "WAN Miniport (Network Monitor)-Npcap Packet Driver (NPCAP)")]
    [InlineData(
        "Local Area Connection* 10-QoS Packet Scheduler-0000",
        "WAN Miniport (Network Monitor)-QoS Packet Scheduler-0000")]
    [InlineData(
        "Local Area Connection* 10-WFP LightWeight Filter-0000",
        "WAN Miniport (Network Monitor)-WFP LightWeight Filter-0000")]
    [InlineData(
        "Test Wi-Fi-Native WiFi Filter Driver-0000",
        "Test Wireless Adapter-Native WiFi Filter Driver-0000")]
    [InlineData(
        "Local Area Connection* 10",
        "WAN Miniport (Network Monitor)")]
    [InlineData(
        "VMware Network Adapter VMnet1",
        "VMware Virtual Ethernet Adapter for VMnet1")]
    [InlineData(
        "Local Area Connection* 11",
        "Microsoft Wi-Fi Direct Virtual Adapter #3")]
    [InlineData(
        "vEthernet (Default Switch)",
        "Hyper-V Virtual Ethernet Adapter")]
    [InlineData(
        "Pseudo-Interface 1",
        "Software Pseudo Interface")]
    public void Filter_and_virtual_pseudo_interfaces_are_not_capture_capable(
        string name,
        string description)
    {
        Assert.False(
            NetworkInterfaceManager.IsCaptureCapable(
                name,
                description,
                NetworkInterfaceType.Ethernet,
                isUp: true,
                "02:00:00:00:00:01"));
    }

    [Fact]
    public void An_adapter_without_a_hardware_address_is_not_capture_capable()
    {
        Assert.False(
            NetworkInterfaceManager.IsCaptureCapable(
                "Some adapter",
                "Some adapter",
                NetworkInterfaceType.Ethernet,
                isUp: true,
                macAddress: null));
    }

    [Fact]
    public void A_down_real_adapter_is_not_capture_capable()
    {
        Assert.False(
            NetworkInterfaceManager.IsCaptureCapable(
                "Ethernet",
                "Test Ethernet Adapter",
                NetworkInterfaceType.Ethernet,
                isUp: false,
                "02:00:00:00:00:02"));
    }

    [Theory]
    [InlineData(NetworkInterfaceType.Loopback)]
    [InlineData(NetworkInterfaceType.Tunnel)]
    public void Loopback_and_tunnel_types_are_not_capture_capable(
        NetworkInterfaceType type)
    {
        Assert.False(
            NetworkInterfaceManager.IsCaptureCapable(
                "Adapter",
                "Adapter",
                type,
                isUp: true,
                "00:11:22:33:44:55"));
    }
}
