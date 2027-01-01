# Monthly AWS spend guard

Draft for a single account. Validate locally with `cfn-lint infra/budget/monthly.yaml`.
Create the stack in us-east-1 with the approved monthly ceiling in USD
(`MonthlyUSD`), an operations mailbox (`AlertEmail`) and the EC2 region
(`TargetRegion`). Supply parameters privately. Leave `DisposableIds` empty
for alerts only. The budget measures actual monthly cost before credits
and refunds. Check that this matches the account limit's billing basis.

- Above 50%, review usage and forecast the rest of the month.
- Above 75%, pause disposable launches and check the optional stop action.
- Above 90%, escalate immediately and verify remaining headroom with the
  account owner. Reserve capacity for the control plane and always-on hubs.

[AWS billing data can lag](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html).
These alerts cannot prevent an account-wide suspension. Keep independent
launch limits and finite lifetimes on test machines. Stopped disks still cost money.

## Optional stop action

After testing in a sandbox, update the stack with IAM capability and a
comma-separated allowlist of up to 100 disposable EC2 IDs in one region.
Only include interruptible test machines outside any restart group. Tag them
`BudgetClass=disposable` and restrict who may change tags and the stack.
Never include customer VMs, hubs or the control plane. The execution role
requires the opt-in tag and excludes instances bearing any Enterprise VM
management tag. It permits the SSM stop runbook with no start or terminate
permission. See the [AWS action definition](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-budgets-budgetsaction-ssmactiondefinition.html).

Test with an isolated disposable instance and verify the email, action
history, SSM execution and EC2 state. Use the IAM simulator to verify
StopInstances is denied for a missing opt-in tag and for each management
tag even with opt-in. Treat a failed action as an incident and stop eligible
test machines manually. Review IDs whenever capacity changes. This is a
threshold action and does not cover later launches automatically. Clear
the list to remove the action and its role while keeping notifications.
