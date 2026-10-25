using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.UnitTests.Operations;

public sealed class RestoreDeletionPrecisionTests
{
    [Theory]
    [InlineData(0)] [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)]
    [InlineData(5)] [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)]
    public void Scheduled_deletion_keeps_seven_days_after_postgresql_precision_loss(int residualTicks)
    {
        var now = DateTimeOffset.Parse("2026-10-22T11:37:15.609034Z").AddTicks(residualTicks);
        var organization = new Organization { Status = "active" };
        Assert.True(OrganizationLifecycle.ReplayScheduleDeletion(organization, now.AddDays(1), now));
        AssertSafePersistedDeadline(organization.DeletionDueAt!.Value, now);
    }

    [Theory]
    [InlineData(0)] [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)]
    [InlineData(5)] [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)]
    public void Postponed_deletion_keeps_seven_days_after_postgresql_precision_loss(int residualTicks)
    {
        var now = DateTimeOffset.Parse("2026-10-22T11:37:15.609034Z").AddTicks(residualTicks);
        var original = now.AddDays(1);
        var organization = new Organization { Status = "deletion_scheduled", DeletionDueAt = original };
        Assert.Equal(original, OrganizationLifecycle.PostponeDeletion(organization, now));
        AssertSafePersistedDeadline(organization.DeletionDueAt!.Value, now);
    }

    [Fact]
    public void A_later_existing_deadline_is_preserved()
    {
        var now = DateTimeOffset.Parse("2026-10-22T11:37:15.6090349Z");
        var due = now.AddDays(10);
        var organization = new Organization { Status = "deletion_scheduled", DeletionDueAt = due };
        Assert.Null(OrganizationLifecycle.PostponeDeletion(organization, now));
        Assert.Equal(due, organization.DeletionDueAt);
    }

    private static void AssertSafePersistedDeadline(DateTimeOffset due, DateTimeOffset now)
    {
        var persisted = due.AddTicks(-(due.Ticks % TimeSpan.TicksPerMicrosecond));
        var earliest = now + OrganizationLifecycle.RestoreDeletionGrace;
        Assert.True(persisted >= earliest);
        Assert.True(persisted - earliest < TimeSpan.FromMicroseconds(1));
    }
}
