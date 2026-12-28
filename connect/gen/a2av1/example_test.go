package a2av1_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
)

func ExampleTask() {
	task := &a2av1.Task{
		Id:        "ucp-checkout-chk_123",
		ContextId: "chk_123",
		Status: &a2av1.TaskStatus{
			State: a2av1.TaskState_TASK_STATE_WORKING,
		},
	}
	fmt.Println(task.GetId(), task.GetStatus().GetState())
	// Output: ucp-checkout-chk_123 TASK_STATE_WORKING
}
