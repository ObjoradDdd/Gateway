package handler

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func UnaryClientInterceptor() grpc.UnaryClientInterceptor {
	return func(
		ctx context.Context,
		method string,
		req, reply interface{},
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		if userID, ok := ctx.Value(UserIDKey).(int); ok {
			ctx = metadata.AppendToOutgoingContext(ctx, "x-user-id", fmt.Sprintf("%d", userID))
		}

		return invoker(ctx, method, req, reply, cc, opts...)
	}
}
