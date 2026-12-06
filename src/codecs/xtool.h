/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_XTOOL_H
#define SMG_XTOOL_H

#include "common/smg_types.h"

/* Decode an XTool XTL0 file (Zstd 1.4.4 or DirectStorage GDeflate) to output_path */
smg_err_t smg_xtool_decode_file(const char *input_path,
                                const char *output_path,
                                uint64_t expected_size,
                                size_t jobs_opt /* 0 = auto */);

/* Zero-seek streaming XTL0 decoder (pipe/FIFO -> pipe/FIFO) for native Linux bridge */
smg_err_t smg_xtool_decode_stream(int in_fd,
                                  int out_fd,
                                  size_t jobs_opt /* 0 = auto */);

#endif /* SMG_XTOOL_H */
