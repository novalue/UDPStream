#pragma once

#include "../Tools/nv_types.h"
#include <stdint.h>

enum network_data_type : uint8_t {
	NETWORK_DATA_TYPE_UNKNOWN = 0,
	NETWORK_DATA_TYPE_AUTH = 1,
	NETWORK_DATA_TYPE_AUDIO = 2,
	NETWORK_DATA_TYPE_VIDEO = 3,
	NETWORK_DATA_TYPE_COMMAND = 4,
	NETWORK_DATA_TYPE_CONTROL = 5,
	NETWORK_DATA_TYPE_RAW = 6
};

#pragma pack(push, 1)
struct network_packet_header {
	uint64_t Timestamp;
	// The signature is used to identify the connection, being updated by the server every new tick. 
	// The client must use the same signature to send data to the server, otherwise the server will kick the client.
	uint32_t Signature;				
	uint32_t ClientID;
	uint32_t DataSize;
	network_data_type DataType;
	uint8_t Loopback;
	uint8_t Flags;
};
#pragma pack(pop)