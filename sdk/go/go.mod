module github.com/Mindburn-Labs/helm-ai-kernel/sdk/go

go 1.26.12

require (
	connectrpc.com/connect v1.21.1
	google.golang.org/grpc v1.84.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260819154853-08b0e4226688 // indirect
)

// Go reads retractions only from the highest version, so keep these for good.
retract (
	v1.2.4 // Published only to carry these retractions; use the latest version.
	v1.2.3 // Published by accident from a test fixture; contains no SDK code.
)
