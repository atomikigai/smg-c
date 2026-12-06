/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_SREP_H
#define SMG_SREP_H

#include "common/smg_types.h"

smg_err_t smg_srep_decode_file(const char *input_path, const char *output_path, uint64_t expected_size);

#endif /* SMG_SREP_H */
