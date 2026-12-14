static int
futex_should_block(gaddr_t uaddr, uint32_t val)
{
  uint32_t uval;
  if (copy_from_user(&uval, uaddr, sizeof uval))
    return -LINUX_EFAULT;
  if (uval != val)
    return -LINUX_EAGAIN;
  return 0;
}
