from final import *
def m(s): V(s,'aws_lb.nlb')['subnets']=['subnet-public-a']
F('F10-nlb-one-zone',s,m,batch+'survives(Batch, LoseA)\n','override LbNlb { in: ApNortheast1a }\n'+batch+'survives(Batch, LoseA)\n')
