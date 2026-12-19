#pragma once

#include <stdint.h>

#define PRINT_SPACED_T(name) name
#define ENUM_DEFINE_T(name, type, ...) enum class PRINT_SPACED_T( name ) : PRINT_SPACED_T( type ) { __VA_ARGS__ };
#define ENUM_DEFINE_V(name, ...) ENUM_DEFINE_T(name, int, __VA_ARGS__)