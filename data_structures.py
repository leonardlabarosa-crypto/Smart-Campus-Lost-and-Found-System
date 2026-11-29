class Node:
 def __init__(self,key,value): self.key,self.value,self.next=key,value,None
class SinglyLinkedList:
 def __init__(self): self.head=None
 def find(self,key):
  n=self.head
  while n:
   if n.key==key:return n
   n=n.next
  return None
 def insert(self,key,value):
  n=self.find(key)
  if n:n.value=value;return False
  x=Node(key,value);x.next=self.head;self.head=x;return True
 def search(self,key):
  n=self.find(key);return n.value if n else None
 def update(self,key,value):
  n=self.find(key)
  if not n:return False
  n.value=value;return True
 def delete(self,key):
  p=None;n=self.head
  while n:
   if n.key==key:
    if p:p.next=n.next
    else:self.head=n.next
    return n.value
   p,n=n,n.next
  return None
 def values(self):
  out=[];n=self.head
  while n:out.append(n.value);n=n.next
  return out
class HashTable:
 def __init__(self,capacity=17):self.capacity=capacity;self.buckets=[SinglyLinkedList() for _ in range(capacity)];self.size=0
 def _hash(self,key):
  h=0
  for c in str(key):h=(h*31+ord(c))%self.capacity
  return h
 def _resize(self):
  if self.size/self.capacity<=.75:return
  old=self.values();self.capacity=self.capacity*2+1;self.buckets=[SinglyLinkedList() for _ in range(self.capacity)];self.size=0
  for r in old:self.insert(r['item_id'],r)
 def insert(self,key,value):
  if self.buckets[self._hash(key)].insert(key,value):self.size+=1;self._resize()
 def search(self,key):return self.buckets[self._hash(key)].search(key)
 def update(self,key,value):return self.buckets[self._hash(key)].update(key,value)
 def delete(self,key):
  r=self.buckets[self._hash(key)].delete(key)
  if r is not None:self.size-=1
  return r
 def values(self):
  out=[]
  for b in self.buckets:out.extend(b.values())
  return out
