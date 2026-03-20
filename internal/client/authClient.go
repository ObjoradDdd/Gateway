package client

import (
	"log"

	handler "gatewaytest/internal/handler"
	pb "gatewaytest/internal/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func NewAuthClientConn(host string) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(
		host,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(handler.UnaryClientInterceptor()),
	)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func NewAuthClient(host string) (pb.AuthServiceClient, *grpc.ClientConn, error) {
	conn, err := NewAuthClientConn(host)
	if err != nil {
		log.Fatalf("Failed to connect to auth service: %v", err)
	}
	return pb.NewAuthServiceClient(conn), conn, nil
}
