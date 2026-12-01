using System.Text;
using Microsoft.Extensions.Configuration;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class AssuranceOptionsTests
{
    [Fact]
    public void LoadsCustomerAndDeviceUuidKeysFromJsonConfiguration()
    {
        const string organizationId = "11111111-1111-4111-8111-111111111111";
        const string deviceId = "22222222-2222-4222-8222-222222222222";
        using var json = new MemoryStream(Encoding.UTF8.GetBytes($$"""
            {
              "Assurance": {
                "Enabled": true,
                "Customers": {
                  "{{organizationId}}": {
                    "AteraCustomerId": "42",
                    "AteraInventoryFile": "/etc/sikkerheit/atera-coverage/inventory.json",
                    "Bindings": [{"AteraAgentId": "123", "DeviceId": "{{deviceId}}"}],
                    "ExcludedDeviceIds": {
                      "{{deviceId}}": {"Reason": "Lab PC", "ExpiresAt": "2027-01-01T00:00:00Z"}
                    }
                  }
                }
              }
            }
            """));
        var config = new ConfigurationBuilder().AddJsonStream(json).Build();

        var options = AssuranceOptions.Read(config.GetSection("Assurance"));

        Assert.True(options.Enabled);
        var customer = options.Customers[Guid.Parse(organizationId)];
        Assert.Equal("42", customer.AteraCustomerId);
        Assert.Equal("/etc/sikkerheit/atera-coverage/inventory.json", customer.AteraInventoryFile);
        var binding = Assert.Single(customer.Bindings);
        Assert.Equal("123", binding.AteraAgentId);
        Assert.Equal(Guid.Parse(deviceId), binding.DeviceId);
        var exclusion = customer.ExcludedDeviceIds[Guid.Parse(deviceId)];
        Assert.Equal("Lab PC", exclusion.Reason);
        Assert.Equal(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), exclusion.ExpiresAt);
    }
}
