using Sikkerheit.Agent.Collectors.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class MachineInactivityPolicyTests
{
    [Fact]
    public void A_missing_value_in_a_readable_key_is_disabled_but_an_unavailable_key_is_unknown()
    {
        Assert.Equal(0, MachineInactivityPolicy.Read(true, false, null));
        Assert.Null(MachineInactivityPolicy.Read(false, false, null));
        Assert.Null(MachineInactivityPolicy.Read(false, true, 900));
        Assert.Null(MachineInactivityPolicy.Read(true, false, 900));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(900)]
    [InlineData(599940)]
    public void Valid_dword_seconds_are_preserved(int value) => Assert.Equal(value, MachineInactivityPolicy.Read(true, true, value));

    [Fact]
    public void Wrong_types_ranges_and_a_value_removed_during_the_read_remain_unknown()
    {
        foreach (var value in new object?[] { null, "900", 900L, -1, 599941, true })
            Assert.Null(MachineInactivityPolicy.Read(true, true, value));
    }
}
