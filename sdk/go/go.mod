module github.com/Mindburn-Labs/helm-ai-kernel/sdk/go

go 1.26.12

require (
	connectrpc.com/connect v1.21.1
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261208174415-ec42e8b014cb // indirect
)

// Go reads retractions only from the highest version, so keep these for good.
retract (
	v1.2.4 // Published only to carry these retractions; use the latest version.
	v1.2.3 // Published by accident from a test fixture; contains no SDK code.
)
