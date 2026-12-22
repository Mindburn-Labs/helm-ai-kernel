package shellscan

import (
	"strings"
	"testing"
)

// TestClassifyDecidesHostedDataDeletes covers deletions that no file on this
// machine shows: GitHub, AWS, and the named volumes of a container engine.
// They are decided like "aws s3 rm" and "terraform destroy".
func TestClassifyDecidesHostedDataDeletes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command string
		reason  string // substring expected in Result.Reason
	}{
		{"gh-repo-delete", "gh repo delete octo/app --yes", "gh repo delete"},
		{"gh-repo-option-first", "gh -R octo/app issue delete 5 --yes", "gh issue delete"},
		{"gh-repo-option-attached", "gh release --repo=octo/app delete v1", "gh release delete"},
		{"gh-org-option-first", "gh secret --org octo delete TOKEN", "gh secret delete"},
		{"gh-secret-remove-alias", "gh secret remove TOKEN", "gh secret remove"},
		{"gh-codespace-alias", "gh cs delete --all", "gh cs delete"},
		{"gh-release-asset", "gh release delete-asset v1 app.zip", "gh release delete-asset"},
		{"gh-project-item", "gh project item-delete 1 --owner octo --id X", "gh project item-delete"},
		{"gh-help-taken-back", "gh repo delete octo/app --yes --help --help=false", "gh repo delete"},
		{"gh-help-as-option-value", "gh project delete 5 --owner octo --format json --jq --help", "gh project delete"},
		{"gh-api-short", "gh api -X DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-short-attached", "gh api -XDELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-short-equals", "gh api -X=DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-short-combined", "gh api -iXDELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-long", "gh api repos/octo/app --method DELETE", "gh api with method DELETE"},
		{"gh-api-long-attached", "gh api repos/octo/app --method=delete", "gh api with method DELETE"},
		{"gh-api-last-method-wins", "gh api -X GET -X DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-method-before-subcommand", "gh -X DELETE api repos/octo/app", "gh api with method DELETE"},

		{"aws-ec2-terminate", "aws ec2 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-global-options", "aws --profile prod --region=eu-west-1 ec2 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-option-before-operation", "aws ec2 --region eu-west-1 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-dry-run-negated", "aws ec2 terminate-instances --instance-ids i-0123 --dry-run --no-dry-run", "aws ec2 terminate-instances"},
		{"aws-dry-run-negated-short", "aws ec2 terminate-instances --instance-ids i-0123 --dry-run --no-dry", "aws ec2 terminate-instances"},
		{"aws-rds-delete", "aws rds delete-db-instance --db-instance-identifier prod --skip-final-snapshot", "aws rds delete-db-instance"},
		{"aws-rds-instance-named-help", "aws rds delete-db-instance --db-instance-identifier help", "aws rds delete-db-instance"},
		{"aws-dynamodb-delete-table", "aws dynamodb delete-table --table-name users", "aws dynamodb delete-table"},
		{"aws-ecr-batch-delete", "aws ecr batch-delete-image --repository-name app --image-ids imageTag=v1", "aws ecr batch-delete-image"},
		{"aws-kms-schedule-deletion", "aws kms schedule-key-deletion --key-id k", "aws kms schedule-key-deletion"},
		{"aws-s3-rb", "aws s3 rb s3://backups --force", "aws s3 rb"},

		{"compose-down-short", "docker compose down -v", "docker compose down --volumes"},
		{"compose-down-long", "docker compose down --volumes", "docker compose down --volumes"},
		{"compose-down-attached", "docker compose down --volumes=true", "docker compose down --volumes"},
		{"compose-down-combined", "docker compose down -vt 5", "docker compose down --volumes"},
		{"compose-down-after-service", "docker compose down db --timeout 5 -v", "docker compose down --volumes"},
		{"compose-options-first", "docker compose -f a.yml -fb.yml --profile dev -p app down -v", "docker compose down --volumes"},
		{"compose-computed-file", `docker compose -f "$FILE" down -v`, "docker compose down --volumes"},
		{"compose-dry-run-off", "docker compose --dry-run down -v --dry-run=false", "docker compose down --volumes"},
		{"compose-docker-context", "docker --context prod compose down -v", "docker compose down --volumes"},
		{"compose-one-word", "docker-compose -f prod.yml down -v", "docker-compose down --volumes"},
		{"volume-rm", "docker volume rm pgdata", "docker volume rm"},
		{"volume-remove", "docker volume remove -f pgdata", "docker volume remove"},
		{"volume-named-like-an-option", "docker volume rm pgdata -- --help", "docker volume rm"},
		{"volume-prune", "docker volume prune --all --force", "docker volume prune"},
		{"system-prune-volumes", "docker system prune -af --volumes", "docker system prune --volumes"},
		{"podman-volume-rm", "podman --connection prod volume rm pgdata", "podman volume rm"},
		{"podman-compose-down", "podman compose down -v", "podman compose down --volumes"},
		{"podman-system-prune", "podman system prune --volumes", "podman system prune --volumes"},
		{"podman-system-reset", "podman system reset --force", "podman system reset"},
		{"podman-rm-force", "podman rm -f web", "podman rm -f"},

		// Wrappers, chains and pipes.
		{"wrapped-sudo", "sudo -u root docker volume rm pgdata", "docker volume rm"},
		{"wrapped-env", "env GH_TOKEN=x gh repo delete octo/app --yes", "gh repo delete"},
		{"wrapped-assignment", "AWS_PROFILE=prod aws ec2 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"wrapped-bash-c", `bash -c "docker compose down -v"`, "docker compose down --volumes"},
		{"wrapped-timeout", "timeout 30 gh api -X DELETE repos/octo/app", "gh api with method DELETE"},
		{"wrapped-path", "/usr/local/bin/gh repo delete octo/app --yes", "gh repo delete"},
		{"chained-and", "cd app && docker compose down -v && docker compose up -d", "docker compose down --volumes"},
		{"piped-confirmation", "yes | gh repo delete octo/app", "gh repo delete"},
		{"piped-xargs", "docker volume ls -q | xargs docker volume rm", "docker volume rm"},

		// A word computed at run time that can hold the deletion fails closed.
		{"computed-gh-group", `gh "$GROUP" delete x`, "gh with a dynamic subcommand"},
		{"computed-gh-action", `gh repo "$ACTION" octo/app`, "gh repo with a dynamic subcommand"},
		{"computed-gh-method", `gh api -X "$METHOD" repos/octo/app`, "gh api with a method that cannot be resolved"},
		{"computed-gh-method-glob", "gh api -X DEL* repos/octo/app", "gh api with a method that cannot be resolved"},
		{"computed-gh-method-attached", `gh api --method=$METHOD repos/octo/app`, "gh api with a method that cannot be resolved"},
		{"computed-gh-option", `gh api "$OPTION" repos/octo/app`, "gh api with a method that cannot be resolved"},
		{"computed-gh-option-head", `gh api "${OPTION}DELETE" repos/octo/app`, "gh api with a method that cannot be resolved"},
		{"computed-gh-help", `gh repo delete octo/app --yes --help "$OPTION"`, "gh repo delete"},
		{"computed-aws-operation", `aws ec2 "$OPERATION" --instance-ids i-0123`, "aws ec2 invocation with a dynamic operation"},
		{"computed-aws-dry-run", `aws ec2 terminate-instances --dry-run "$OPTION"`, "aws ec2 terminate-instances"},
		{"computed-compose-command", `docker compose "$COMMAND" -v`, "docker compose with a dynamic subcommand"},
		{"computed-compose-option", `docker compose down "$OPTION"`, "docker compose down with unresolvable flags"},
		{"computed-compose-switch", `docker compose down --volumes=$ON`, "docker compose down with unresolvable flags"},
		{"computed-compose-dry-run", `docker compose --dry-run=$ON down -v`, "docker compose down --volumes"},
		{"computed-volume-command", `docker volume "$COMMAND" pgdata`, "docker volume with a dynamic subcommand"},
		{"computed-prune-option", `docker system prune "$OPTION"`, "docker system prune with unresolvable flags"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Classify(tc.command)
			if !res.Decide || !res.RequiresShellDecision {
				t.Fatalf("Classify(%q) reached no shell decision (commands=%+v)", tc.command, res.Commands)
			}
			if !strings.Contains(res.Reason, tc.reason) {
				t.Fatalf("Classify(%q).Reason = %q, want substring %q", tc.command, res.Reason, tc.reason)
			}
		})
	}
}

// TestClassifyPassesHostedDataNearMisses keeps the everyday calls of the same
// tools undecided: under the default profile a decision is a denial.
func TestClassifyPassesHostedDataNearMisses(t *testing.T) {
	for _, command := range []string{
		// Reads and ordinary changes.
		"gh --version",
		"gh repo view octo/app",
		"gh repo view delete",
		"gh repo clone octo/delete",
		"gh pr list --json number,title",
		`gh pr -R "$REPO" list`,
		`gh co "$NUMBER"`,
		"gh pr merge 5 --squash --delete-branch",
		"gh browse --no-browser delete",
		"gh alias delete co",
		"gh run list --workflow delete",
		"gh api repos/octo/app",
		"gh api -X GET repos/octo/app",
		"gh api --method=GET repos/octo/app",
		"gh api -X DELETE -X GET repos/octo/app",
		"gh api repos/octo/app/issues -f title=DELETE -f body='-X DELETE'",
		"gh api repos/octo/app/issues -f -XDELETE",
		"gh api graphql -f query='query { viewer { login } }'",
		`gh api "repos/$OWNER/$REPO/pulls" --jq "$FILTER"`,
		"gh api repos/octo/app/pulls/$NUMBER/comments --paginate",
		`gh api graphql -F owner="$OWNER" -f query="$QUERY"`,
		"aws ec2 describe-instances --instance-ids i-0123",
		"aws ec2 --region eu-west-1 describe-instances",
		"aws ec2 stop-instances --instance-ids i-0123",
		"aws rds describe-db-instances",
		"aws s3 cp delete-me.txt s3://bucket/delete-me.txt",
		"aws sts get-caller-identity",
		"aws login --remote",
		"aws sqs delete-message --queue-url q --receipt-handle h",
		"aws ec2 delete-tags --resources i-0123 --tags Key=env",
		"aws logs delete-retention-policy --log-group-name app",
		"aws ssm terminate-session --session-id s",
		"docker compose up -d",
		"docker compose down",
		"docker compose down --remove-orphans -t 5",
		"docker compose down --volumes=false",
		"docker compose -f docker-compose.prod.yml up -d",
		`docker compose -f "$FILE" --env-file "$ENVFILE" up -d`,
		"docker compose -p down up -d",
		"docker compose exec db down -v",
		"docker compose run -v ./data:/data app down",
		"docker-compose down",
		"docker-compose --version",
		"docker volume ls",
		"docker volume inspect rm",
		"docker volume create pgdata",
		"docker system df -v",
		"docker system prune -af",
		"docker system prune --filter label=--volumes",
		"docker run -v pgdata:/data alpine volume rm",
		"podman --version",
		"podman --remote ps -a",
		"podman volume ls",
		"podman rm stopped",

		// Help and dry runs delete nothing.
		"gh repo delete --help",
		"gh api --help",
		"aws ec2 terminate-instances help",
		"aws rds delete-db-instance --help",
		"aws ec2 terminate-instances --instance-ids i-0123 --dry-run",
		"docker compose down --help",
		"docker compose --dry-run down -v",
		"docker compose down -v --dry-run",
		"docker volume --help",
		"docker volume rm --help",

		// The words as data.
		`git commit -m "gh repo delete octo/app; docker compose down -v"`,
		`gh issue create --title "aws ec2 terminate-instances" --body "docker volume rm pgdata"`,
		`echo "gh api -X DELETE repos/octo/app"`,
		"ls # gh repo delete octo/app",
		"grep -rn 'docker volume rm' docs",
		"cat <<'EOF'\naws ec2 terminate-instances\nEOF",
		"man gh-repo-delete",
		"gh help repo delete",
	} {
		t.Run(command, func(t *testing.T) {
			if res := Classify(command); res.Decide {
				t.Fatalf("Classify(%q).Decide = true (%s), want false", command, res.Reason)
			}
		})
	}
}
