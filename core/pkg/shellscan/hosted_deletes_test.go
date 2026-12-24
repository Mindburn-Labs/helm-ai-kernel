package shellscan

import (
	"strings"
	"testing"
)

// TestClassifyDecidesHostedDataDeletes covers deletions that no file on this
// machine shows: GitHub, AWS, and the named volumes of a container engine.
// They are decided like "aws s3 rm" and "terraform destroy".
func TestClassifyDecidesHostedDataDeletes(t *testing.T) {
	const computedArgument = "gh api with an argument that cannot be resolved statically and may be -X DELETE"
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
		{"gh-switch-takes-a-word", "gh --yes octo/app repo delete", "gh repo delete"},
		{"gh-switch-between-words", "gh repo --yes octo/app delete", "gh repo delete"},
		{"gh-switch-takes-an-option", "gh --yes -R issue delete octo/app 5", "gh issue delete"},
		{"gh-empty-word", `gh "" project field-delete --id F`, "gh project field-delete"},
		{"gh-deploy-key", "gh repo deploy-key delete 1", "gh repo deploy-key delete"},
		{"gh-autolink", "gh repo autolink delete 1", "gh repo autolink delete"},
		{"gh-issue-artifact", "gh issue artifact delete 5 1", "gh issue artifact delete"},
		{"gh-event-subscription", "gh event subscription delete 1", "gh event subscription delete"},
		{"gh-unknown-option-before-help", "gh repo delete octo/app --new-option --help", "gh repo delete"},
		{"gh-help-taken-back", "gh repo delete octo/app --yes --help --help=false", "gh repo delete"},
		{"gh-help-as-option-value", "gh project delete 5 --owner octo --format json --jq --help", "gh project delete"},
		{"gh-api-short", "gh api -X DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-short-attached", "gh api -XDELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-after-unknown-letter", "gh api -ZXDELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-short-equals", "gh api -X=DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-short-combined", "gh api -iXDELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-long", "gh api repos/octo/app --method DELETE", "gh api with method DELETE"},
		{"gh-api-long-attached", "gh api repos/octo/app --method=delete", "gh api with method DELETE"},
		{"gh-api-last-method-wins", "gh api -X GET -X DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-switch-takes-a-word", "gh --silent repos/octo/app api -X DELETE", "gh api with method DELETE"},
		{"gh-api-switch-takes-an-option", "gh --silent -X api DELETE repos/octo/app", "gh api with method DELETE"},
		{"gh-api-method-before-subcommand", "gh -X DELETE api repos/octo/app", "gh api with method DELETE"},

		{"aws-ec2-terminate", "aws ec2 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-global-options", "aws --profile prod --region=eu-west-1 ec2 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-option-before-operation", "aws ec2 --region eu-west-1 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-s3-short-profile", "aws s3 --prof prod rm s3://backups --recursive", "aws s3 rm"},
		{"aws-s3-short-region", "aws s3 --reg eu-west-1 rm s3://backups --recursive", "aws s3 rm"},
		{"aws-s3-short-endpoint", "aws s3 --endpoint http://localhost rm s3://backups/k", "aws s3 rm"},
		{"aws-s3-binary-format", "aws s3 --cli-binary-format raw-in-base64-out rm s3://backups --recursive", "aws s3 rm"},
		{"aws-ec2-short-region", "aws ec2 --reg eu-west-1 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-unknown-option-computed", `aws s3 --new-option x "$OPERATION" s3://backups`, "aws s3 invocation with a dynamic operation"},
		{"aws-ec2-region-attached", "aws ec2 --reg=eu-west-1 terminate-instances --instance-ids i-0123", "aws ec2 terminate-instances"},
		{"aws-ec2-force", "aws ec2 terminate-instances --instance-ids i-0123 --force --skip-os-shutdown", "aws ec2 terminate-instances"},
		{"aws-ec2-force-no-dry-run", "aws ec2 terminate-instances --instance-ids i-0123 --force --dry-run --no-dry-run", "aws ec2 terminate-instances"},
		{"aws-unknown-option-part-computed", `aws s3 --new-option x "r$OPERATION" s3://backups`, "aws s3 invocation with a dynamic operation"},
		{"aws-query-named-dry-run", "aws ec2 terminate-instances --instance-ids i-0123 --query --dry-run", "aws ec2 terminate-instances"},
		{"aws-dry-run-negated", "aws ec2 terminate-instances --instance-ids i-0123 --dry-run --no-dry-run", "aws ec2 terminate-instances"},
		{"aws-dry-run-negated-short", "aws ec2 terminate-instances --instance-ids i-0123 --dry-run --no-dry", "aws ec2 terminate-instances"},
		{"aws-rds-delete", "aws rds delete-db-instance --db-instance-identifier prod --skip-final-snapshot", "aws rds delete-db-instance"},
		{"aws-rds-instance-named-help", "aws rds delete-db-instance --db-instance-identifier help", "aws rds delete-db-instance"},
		{"aws-dynamodb-delete-table", "aws dynamodb delete-table --table-name users", "aws dynamodb delete-table"},
		{"aws-ecr-batch-delete", "aws ecr batch-delete-image --repository-name app --image-ids imageTag=v1", "aws ecr batch-delete-image"},
		{"aws-kms-schedule-deletion", "aws kms schedule-key-deletion --key-id k", "aws kms schedule-key-deletion"},
		{"aws-sqs-purge", "aws sqs purge-queue --queue-url q", "aws sqs purge-queue"},
		{"aws-s3-rb", "aws s3 rb s3://backups --force", "aws s3 rb"},

		{"compose-down-short", "docker compose down -v", "docker compose down --volumes"},
		{"compose-down-long", "docker compose down --volumes", "docker compose down --volumes"},
		{"compose-down-attached", "docker compose down --volumes=true", "docker compose down --volumes"},
		{"compose-down-combined", "docker compose down -vt 5", "docker compose down --volumes"},
		{"compose-down-short-value", "docker compose down -v=true", "docker compose down --volumes"},
		{"compose-down-after-unknown-letter", "docker compose down -Zv", "docker compose down --volumes"},
		{"compose-down-after-service", "docker compose down db --timeout 5 -v", "docker compose down --volumes"},
		{"compose-options-first", "docker compose -f a.yml -fb.yml --profile dev -p app down -v", "docker compose down --volumes"},
		{"compose-computed-file", `docker compose -f "$FILE" down -v`, "docker compose down --volumes"},
		{"compose-workdir", "docker compose --workdir . down -v", "docker compose down --volumes"},
		{"compose-insecure-registry", "docker compose --insecure-registry r down -v", "docker compose down --volumes"},
		{"compose-workdir-named-dry-run", "docker compose --workdir --dry-run down -v", "docker compose down --volumes"},
		{"compose-unknown-option", "docker compose --new-option x down -v", "docker compose down --volumes"},
		{"compose-unknown-option-takes-option", "docker compose --new-option -f down -v", "docker compose down --volumes"},
		{"compose-dry-run-off", "docker compose --dry-run down -v --dry-run=false", "docker compose down --volumes"},
		{"compose-docker-context", "docker --context prod compose down -v", "docker compose down --volumes"},
		{"compose-one-word", "docker-compose -f prod.yml down -v", "docker-compose down --volumes"},
		{"podman-compose", "podman-compose --in-pod false down -v", "podman-compose down --volumes"},
		{"podman-compose-provider-rmi", "podman compose down --rmi -v", "podman compose down --volumes"},
		{"podman-compose-provider-short", "podman --remote compose down --vol", "podman compose down --volumes"},
		{"podman-compose-provider-switch-value", "podman compose down -v=true", "podman compose down --volumes"},
		{"podman-compose-provider-unknown-option", "podman compose --new-option --dry-run down -v", "podman compose down --volumes"},
		{"podman-compose-rmi-alone", "podman-compose down --rmi -v", "podman-compose down --volumes"},
		{"podman-compose-rmi-value", "podman-compose down --rmi local -v", "podman-compose down --volumes"},
		{"podman-compose-rmi-computed", `podman-compose down --rmi "$IMAGES"`, "podman-compose down with unresolvable flags"},
		{"podman-compose-short", "podman-compose down --vol", "podman-compose down --volumes"},
		{"volume-rm", "docker volume rm pgdata", "docker volume rm"},
		{"volume-remove", "docker volume remove -f pgdata", "docker volume remove"},
		{"volume-help-taken-back", "docker volume rm pgdata -h=false", "docker volume rm"},
		{"volume-named-like-an-option", "docker volume rm pgdata -- --help", "docker volume rm"},
		{"volume-prune", "docker volume prune --all --force", "docker volume prune"},
		{"system-prune-volumes", "docker system prune -af --volumes", "docker system prune --volumes"},
		{"podman-volume-rm", "podman --connection prod volume rm pgdata", "podman volume rm"},
		{"podman-compose-down", "podman compose down -v", "podman compose down --volumes"},
		{"podman-system-prune", "podman system prune --volumes", "podman system prune --volumes"},
		{"podman-system-reset", "podman system reset --force", "podman system reset"},
		{"podman-machine-reset", "podman machine reset --force", "podman machine reset"},
		{"podman-machine-rm", "podman machine rm -f default", "podman machine rm"},
		{"podman-kube-down", "podman kube down --force pod.yml", "podman kube down --force"},
		{"podman-rm-computed", `podman rm "$CONTAINER"`, "podman rm with unresolvable flags"},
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
		{"computed-gh-option", `gh api "$OPTION" repos/octo/app`, computedArgument},
		{"computed-gh-option-head", `gh api "${OPTION}DELETE" repos/octo/app`, computedArgument},
		{"computed-gh-unquoted", "gh api $URL", computedArgument},
		{"computed-gh-all-arguments", `gh api "$@"`, computedArgument},
		{"computed-gh-default-all-arguments", `gh api "${URL:-$@}"`, computedArgument},
		{"computed-gh-list", `gh api "${ARGS[@]}"`, computedArgument},
		{"computed-gh-list-zsh", `gh api "$ARGS[@]"`, computedArgument},
		{"computed-gh-indirect", `gh api "${!NAME}"`, computedArgument},
		{"computed-gh-name-reference", `a=(-XDELETE repos/o/a); declare -n r='a[@]'; gh api "$r"`, computedArgument},
		{"computed-gh-name-reference-later", `f() { gh api "$r"; }; typeset -gn r='a[@]'; f`, computedArgument},
		{"computed-gh-name-reference-local", `f() { local -n r=$1; gh api "$r"; }; f 'a[@]'`, computedArgument},
		{"computed-gh-name-reference-builtin", `builtin declare -n r='a[@]'; gh api "$r"`, computedArgument},
		{"computed-gh-name-reference-eval", `eval "declare -n r='a[@]'"; gh api "$r"`, computedArgument},
		{"computed-gh-name-reference-option", `declare $FLAGS r='a[@]'; gh api "$r"`, computedArgument},
		{"computed-gh-half-quoted", `gh api $OPTION"$URL"`, computedArgument},
		{"computed-gh-two-words", `gh api "$OPTION" "$URL"`, computedArgument},
		{"computed-gh-endpoint-and-unquoted", `gh api "$URL" $EXTRA`, computedArgument},
		{"computed-gh-dash", `gh api "-$OPTION"`, computedArgument},
		{"computed-gh-switch-value", `gh api --paginate="$PAGES" "$URL"`, computedArgument},
		{"computed-gh-xargs", "cat urls.txt | xargs -n1 gh api", computedArgument},
		{"computed-gh-xargs-quoted", `cat urls.txt | xargs gh api "$OPTION"`, computedArgument},
		{"computed-gh-method-quoted-endpoint", `gh api -X "$METHOD" "$URL"`, "gh api with a method that cannot be resolved"},
		{"computed-gh-help", `gh repo delete octo/app --yes --help "$OPTION"`, "gh repo delete"},
		{"computed-aws-operation", `aws ec2 "$OPERATION" --instance-ids i-0123`, "aws ec2 invocation with a dynamic operation"},
		{"computed-aws-dry-run", `aws ec2 terminate-instances --dry-run "$OPTION"`, "aws ec2 terminate-instances"},
		{"computed-compose-command", `docker compose "$COMMAND" -v`, "docker compose with a dynamic subcommand"},
		{"computed-compose-option", `docker compose down "$OPTION"`, "docker compose down with unresolvable flags"},
		{"computed-compose-short", `docker compose down -v$MORE`, "docker compose down --volumes"},
		{"computed-compose-short-middle", `docker compose down "-${MORE}t"`, "docker compose down with unresolvable flags"},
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
		"docker compose down -v=false",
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
		"aws ec2 terminate-instances --instance-ids i-0123 --help",
		"aws ec2 --region eu-west-1 terminate-instances help",
		"aws ec2 terminate-instances --generate-cli-skeleton",
		"aws ec2 terminate-instances --generate-cli-skeleton output",
		"aws ec2 terminate-instances --instance-ids i-0123 --dry-run",
		"docker compose down --help",
		"docker compose --dry-run down -v",
		"docker compose down -v --dry-run",
		"docker volume --help",
		"docker volume rm --help",
		"podman volume prune --dry-run --all",

		// The words as data.
		`git commit -m "gh repo delete octo/app; docker compose down -v"`,
		`gh issue create --title "aws ec2 terminate-instances" --body "docker volume rm pgdata"`,
		`echo "gh api -X DELETE repos/octo/app"`,
		"ls # gh repo delete octo/app",
		"grep -rn 'docker volume rm' docs",
		"cat <<'EOF'\naws ec2 terminate-instances\nEOF",
		"man gh-repo-delete",
		"gh help repo delete",

		// Options the tool reads before the subcommand, or that carry a value.
		"gh --json number pr list",
		"gh issue --state open list --label delete",
		`gh api "$URL"`,
		`declare -r URL=repos/octo/app; gh api "$URL"`,
		`export "$K=$V"; gh api "$URL"`,
		`export -n FOO; gh api "$URL"`,
		`readonly "$K"; gh api "$URL"`,
		`gh api -X GET "$URL"`,
		`gh api "$URL" --paginate --jq '.[].name'`,
		`gh api "${BASE%/}/pulls"`,
		`gh api -H "$HEADER" "$BASE$PATH_PART"`,
		`gh api -q"$FILTER" repos/octo/app`,
		"aws s3 --prof prod sync build s3://bucket",
		"aws lambda --reg eu-west-1 invoke --function-name delete-user out.json",
		"aws lambda --reg=eu-west-1 invoke --function-name delete-user out.json",
		`aws lambda --reg eu-west-1 invoke --function-name "$FUNCTION" out.json`,
		"aws ec2 terminate-instances --instance-ids i-0123 --force --dry-run",
		"aws ec2 terminate-instances --instance-ids i-0123 --skip-os-shutdown --dry-run",
		"aws ec2 terminate-instances --instance-ids i-0123 --force --help",
		`docker compose down --rmi "$IMAGES"`,
		"docker compose down --rmi -v", // Compose refuses this and the next
		"docker compose down --vol",
		"podman compose down --rmi all",
		"podman compose down -v=false",
		"podman-compose down --rmi local",
		"podman-compose --no-cleanup --dry-run down -v",
		"aws lambda --cli-binary-format raw-in-base64-out invoke --function-name delete-user out.json",
		"aws ec2 --debug describe-instances",
		"aws --cli-binary-format raw-in-base64-out lambda invoke --function-name f out.json",
		"docker compose --workdir . ps",
		"docker compose --new-option x up -d",
		`docker compose -f"$FILE" up -d`,
		`docker compose down -t"$SECONDS_LEFT"`,
		"podman-compose --in-pod false up -d",
		"podman kube down pod.yml",
		"podman machine start",
	} {
		t.Run(command, func(t *testing.T) {
			if res := Classify(command); res.Decide {
				t.Fatalf("Classify(%q).Decide = true (%s), want false", command, res.Reason)
			}
		})
	}
}

// TestClassifyReadsPodmanGlobalOptions checks each global option of podman, as
// its source declares them, in every spelling: none hides a delete after it,
// and none makes a harmless command need a decision.
func TestClassifyReadsPodmanGlobalOptions(t *testing.T) {
	var spellings []string
	for _, option := range strings.Fields(`
		--cdi-spec-dir --cgroup-manager --config --connection --conmon --context
		--cpu-profile --default-mounts-file --events-backend --hooks-dir --host
		--identity --imagestore --log-level --max-workers --memory-profile
		--module --namespace --network-backend --network-cmd-path
		--network-config-dir --out --pull-option --registries-conf --root
		--runroot --runtime --runtime-flag --ssh --storage-driver --storage-opt
		--tls-ca --tls-cert --tls-details --tls-key --tmpdir --url --volumepath`) {
		spellings = append(spellings, option+" x", option+"=x", option+` "$VALUE"`, option+`="$VALUE"`, option+" volume")
	}
	for _, option := range []string{"-c", "-H"} {
		spellings = append(spellings, option+" x", option+"x", option+` "$VALUE"`, option+`"$VALUE"`)
	}
	for _, option := range strings.Fields("--debug --noout --remote --syslog --trace --transient-store") {
		spellings = append(spellings, option, option+"=true", option+"=false")
	}
	spellings = append(spellings, "-r", "-r=true", "-D", "-rD", "-rc x", "--remote --url tcp://h:1 --tls-ca ca.crt")
	for _, spelling := range spellings {
		if command := "podman " + spelling + " ps --all"; Classify(command).Decide {
			t.Errorf("Classify(%q).Decide = true (%s), want false", command, Classify(command).Reason)
		}
		if command := "podman " + spelling + " rm stopped"; Classify(command).Decide {
			t.Errorf("Classify(%q).Decide = true (%s), want false", command, Classify(command).Reason)
		}
		for tail, reason := range map[string]string{"volume rm pgdata": "podman volume rm", "rm --force web": "podman rm --force"} {
			if command := "podman " + spelling + " " + tail; !strings.Contains(Classify(command).Reason, reason) {
				t.Errorf("Classify(%q).Reason = %q, want substring %q", command, Classify(command).Reason, reason)
			}
		}
	}
	for command, want := range map[string]bool{
		"podman --help": false, "podman -h": false, "podman --version": false, "podman -v": false, "podman": false,
		"podman --new-option x volume rm pgdata": true, `podman "$COMMAND" pgdata`: true,
	} {
		if res := Classify(command); res.Decide != want {
			t.Errorf("Classify(%q).Decide = %t (%s), want %t", command, res.Decide, res.Reason, want)
		}
	}
}

// TestClassifyPassesHelpAndVersion covers the information options that come
// before a subcommand. They are skipped, so a delete after one is still found.
func TestClassifyPassesHelpAndVersion(t *testing.T) {
	for _, command := range []string{
		"docker --version", "docker --help", "docker container --help",
		"aws --version", "aws --help", "aws s3 --help",
		"terraform --version", "terraform -version", "terraform --help", "terraform -help",
		"git --version", "git --help",
		"kubectl --version", "kubectl --help",
	} {
		if res := Classify(command); res.Decide {
			t.Errorf("Classify(%q).Decide = true (%s), want false", command, res.Reason)
		}
	}
	for command, reason := range map[string]string{
		"docker --help rm --force web":           "docker rm --force",
		"aws --version s3 rm s3://b --recursive": "aws s3 rm",
		"terraform -version destroy":             "terraform destroy",
		"terraform -help -new-option destroy":    "terraform invocation with a dynamic subcommand",
		"git --version push --force":             "git push force",
		"kubectl --help delete pod web":          "kubectl delete",
		`docker --version "$COMMAND"`:            "docker invocation with a dynamic subcommand",
	} {
		if res := Classify(command); !strings.Contains(res.Reason, reason) {
			t.Errorf("Classify(%q).Reason = %q, want substring %q", command, res.Reason, reason)
		}
	}
}
