package laravelapn

import (
	"context"

	"go.laravel.com/notification"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// ChannelName is the registered Laravel for Go notification channel name.
const ChannelName = "apn"

// Notifiable is implemented by recipients that receive push notifications on
// [Channel]. Returning the zero [Route] skips the APNs channel for that
// recipient.
type Notifiable interface {
	APNsRoute() Route
}

// Channel is the Laravel for Go notification channel that delivers
// [apn.Request] values to each [Notifiable]'s [Route].
//
// Because [apn.Request] implements `Validate() error`, Laravel validates every
// message before sending or queueing. Each device token in a route is attempted
// in order and the first error is returned. A Laravel queue retry can repeat
// successful deliveries in a multi-device route; use [SingleRoute] when each
// device requires independent retry isolation.
var Channel = notification.NewChannel[any, Route, apn.Request](ChannelName, routeFor, sendNotification)

func routeFor(notifiable any) Route {
	if n, ok := notifiable.(Notifiable); ok {
		return n.APNsRoute()
	}
	return Route{}
}

func sendNotification(ctx context.Context, route Route, req apn.Request) error {
	if err := req.Validate(); err != nil {
		return err
	}
	svc, ok := TryFrom(ctx)
	if !ok {
		return ErrNoApplicationContext
	}
	client, err := svc.Client()
	if err != nil {
		return err
	}
	if topic := route.Topic(); topic != "" {
		req.Topic = topic
	}

	var firstErr error
	for _, token := range route.DeviceTokens() {
		if _, err := client.Send(ctx, token.Value(), req); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
