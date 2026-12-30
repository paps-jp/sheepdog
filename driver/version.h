/* Driver version: the single place to change it.
 * Used by driver.c (SD_IOCTL_GET_INFO), sheepdog-sensor.rc (file properties)
 * and checked against DriverVer in sheepdog-sensor.inf by make-submission.ps1.
 * Bump it for every build that goes to Partner Center. */
#ifndef SHEEPDOG_DRIVER_VERSION_H
#define SHEEPDOG_DRIVER_VERSION_H

#define SD_DRV_VER_MAJOR 1
#define SD_DRV_VER_MINOR 1
#define SD_DRV_VER_BUILD 0
#define SD_DRV_VER_REV   0
#define SD_DRV_VER_STR   "1.1.0.0"

/* a.b.c.d packed as (a<<24)|(b<<16)|(c<<8)|d, the form SD_DRIVER_INFO.version uses */
#define SD_DRV_VER_PACKED (((unsigned long)SD_DRV_VER_MAJOR << 24) | \
                           ((unsigned long)SD_DRV_VER_MINOR << 16) | \
                           ((unsigned long)SD_DRV_VER_BUILD << 8)  | \
                            (unsigned long)SD_DRV_VER_REV)

#endif
