#include <netlink/netlink.h>
#include <netlink/msg.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#include <stdio.h>
#include <ctype.h> 

#include "hidepid_netlink.h"

static int recv_msg(struct nl_msg* msg, void* arg) {
	struct nlmsghdr* nlh = nlmsg_hdr(msg);
	struct genlmsghdr* ghdr = nlmsg_data(nlh);
	struct nlattr* attrs[ATTR_REPLY + 1];

	genlmsg_parse(nlh, 0, attrs, ATTR_REPLY, NULL);

	if (attrs[ATTR_REPLY]) {
		printf("Received reply = %d\n", nla_get_s32(attrs[ATTR_REPLY]));
	}

	return 0;
}

int main() {
	struct nl_sock* sock;
	int family_id;

	sock = nl_socket_alloc();
	genl_connect(sock);

	family_id = genl_ctrl_resolve(sock, FAMILY_NAME);

	nl_socket_modify_cb(sock, NL_CB_VALID, NL_CB_CUSTOM, recv_msg, NULL);

	char line[1024];
	while (1) {
		if (fgets(line, sizeof(line), stdin) == NULL) {
			break;
		}
		{
			size_t len = strlen(line);
			while (len > 0 && isspace((unsigned char)line[len - 1])) {
				line[len - 1] = '\0';
				len--;
			}
		}
		if (strncmp(line, "quit", 4) == 0) {
			break;
		}
		struct nl_msg* msg = nlmsg_alloc();
		if (strncmp(line, "hide_pid ", 9) == 0) {
			genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0, CMD_ADD_PID, 0);
			int num = atoi(line + 9);
			printf("hide_pid got %d\n", num);
			nla_put_s32(msg, ATTR_VALUE_PID, num);
		} else if (strncmp(line, "hide_comm ", 10) == 0) {
			genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0, CMD_ADD_COMM, 0);
			printf("hide_comm got %s\n", line + 10);
			nla_put_string(msg, ATTR_STR_COMM, line + 10);
		} else if (strncmp(line, "show_pid ", 9) == 0) {
			genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0, CMD_REMOVE_PID, 0);
			int num = atoi(line + 9);
			printf("show_pid got %d\n", num);
			nla_put_s32(msg, ATTR_VALUE_PID, num);
		} else if (strncmp(line, "show_comm ", 10) == 0) {
			genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0, CMD_REMOVE_COMM, 0);
			printf("show_comm got %s\n", line + 10);
			nla_put_string(msg, ATTR_STR_COMM, line + 10);
		} else {
			printf("invalid: %s", line);
			continue;
		}

		int ret = nl_send_auto(sock, msg);

		printf("ret = %d\n", ret);

		nl_recvmsgs_default(sock);
		nlmsg_free(msg);
	}

	nl_socket_free(sock);

	return 0;
}